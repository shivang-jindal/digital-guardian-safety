// Electron shell for Digital Guardian Safety.
// Local-first safety workbench with IPC-exposed persistence, an SSRF-guarded
// URL fetch and report saving. The renderer stays sandboxed: only these narrow,
// named messages cross the bridge.

const { app, BrowserWindow, dialog, ipcMain } = require('electron')
const fs = require('node:fs')
const path = require('node:path')

const { fetchGuarded } = require('./ssrf.cjs')

const MAX_PERSISTED_BYTES = 50 * 1024 * 1024
const MAX_REPORT_BYTES = 5 * 1024 * 1024

function dataFile() {
  return path.join(app.getPath('userData'), 'digital-guardian-data.json')
}

function readData() {
  try {
    const raw = fs.readFileSync(dataFile(), 'utf8')
    return raw ? JSON.parse(raw) : null
  } catch (error) {
    if (error && error.code !== 'ENOENT') console.error('[dg:storage] load failed:', error)
    return null
  }
}

function writeData(data) {
  const file = dataFile()
  const temp = `${file}.tmp`
  const payload = JSON.stringify(data)
  try {
    fs.writeFileSync(temp, payload, 'utf8')
    try {
      fs.renameSync(temp, file)
    } catch (renameError) {
      // Windows can refuse an atomic replacement rename. Keep the direct write
      // path explicit and log it rather than pretending the atomic path worked.
      console.warn('[dg:storage] atomic replace unavailable; using direct write:', renameError.message)
      fs.writeFileSync(file, payload, 'utf8')
      try {
        fs.rmSync(temp, { force: true })
      } catch {
        // best effort cleanup only
      }
    }
  } catch (error) {
    console.error('[dg:storage] save failed:', error)
    throw error
  }
}

function clearData() {
  try {
    fs.rmSync(dataFile(), { force: true })
    fs.rmSync(`${dataFile()}.tmp`, { force: true })
  } catch (error) {
    console.error('[dg:storage] clear failed:', error)
  }
}

function safeFilename(value) {
  const cleaned = String(value ?? '')
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/^\.+/, '')
    .slice(0, 120)
  return cleaned || 'digital-guardian-report.json'
}

function registerIpc() {
  ipcMain.on('dg:load', (event) => {
    event.returnValue = readData()
  })

  ipcMain.on('dg:save', (event, data) => {
    try {
      if (data === null || typeof data !== 'object') throw new Error('refusing to persist non-object data')
      const payload = JSON.stringify(data)
      if (payload.length > MAX_PERSISTED_BYTES) throw new Error('refusing to persist more than 50 MB')
      writeData(data)
      event.returnValue = { ok: true }
    } catch (error) {
      console.error('[dg:storage] save rejected:', error)
      event.returnValue = { ok: false, error: error instanceof Error ? error.message : String(error) }
    }
  })

  ipcMain.on('dg:clear', (event) => {
    clearData()
    event.returnValue = { ok: true }
  })

  ipcMain.handle('dg:fetch-url', async (_event, rawUrl) => {
    if (typeof rawUrl !== 'string' || rawUrl.length === 0 || rawUrl.length > 2048) {
      return { ok: false, error: 'invalid-url' }
    }
    return fetchGuarded(rawUrl, { timeoutMs: 8000, maxBytes: 512 * 1024, maxRedirects: 3 })
  })

  ipcMain.handle('dg:save-report', async (event, filename, content) => {
    try {
      if (typeof content !== 'string') return { ok: false, error: 'report content must be text' }
      if (Buffer.byteLength(content, 'utf8') > MAX_REPORT_BYTES) {
        return { ok: false, error: 'report is larger than 5 MB' }
      }
      const window = BrowserWindow.fromWebContents(event.sender)
      const result = await dialog.showSaveDialog(window ?? undefined, {
        title: 'Save Digital Guardian report',
        defaultPath: path.join(app.getPath('documents'), safeFilename(filename)),
        filters: [
          { name: 'Report', extensions: ['json', 'md', 'txt'] },
          { name: 'All files', extensions: ['*'] },
        ],
      })
      if (result.canceled || !result.filePath) return { ok: false, canceled: true }
      fs.writeFileSync(result.filePath, content, 'utf8')
      return { ok: true, path: result.filePath }
    } catch (error) {
      console.error('[dg:report] save failed:', error)
      return { ok: false, error: error instanceof Error ? error.message : String(error) }
    }
  })
}

function createWindow() {
  const window = new BrowserWindow({
    width: 1400,
    height: 860,
    minWidth: 1000,
    minHeight: 620,
    show: false,
    title: 'Digital Guardian Safety',
    backgroundColor: '#0b1220',
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  })

  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  window.webContents.on('will-navigate', (event) => event.preventDefault())

  window.loadFile(path.join(__dirname, '..', 'dist', 'index.html'))
  window.once('ready-to-show', () => window.show())
}

app.whenReady().then(() => {
  app.setAppUserModelId('com.digital.guardian')
  registerIpc()
  createWindow()
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
