// The only surface exposed to the renderer. No filesystem or Node modules leak
// into the page; every call is a narrow, named IPC message.
const { contextBridge, ipcRenderer } = require('electron')

contextBridge.exposeInMainWorld('dgDesktop', {
  isDesktop: true,
  loadSync: () => ipcRenderer.sendSync('dg:load'),
  saveSync: (data) => {
    const result = ipcRenderer.sendSync('dg:save', data)
    if (result && result.ok === false) throw new Error(result.error || 'Desktop save failed')
    return result
  },
  clearSync: () => ipcRenderer.sendSync('dg:clear'),
  fetchUrl: (url) => ipcRenderer.invoke('dg:fetch-url', url),
  saveReport: (filename, content) => ipcRenderer.invoke('dg:save-report', filename, content),
})
