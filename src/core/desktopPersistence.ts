/** File-backed persistence supplied by the Electron preload bridge. */

import type { DgDesktopAPI } from './desktop'
import type { PersistenceAdapter } from './persistence'
import type { AppData } from './types'

export function isDesktopAvailable(): boolean {
  return typeof window !== 'undefined' && window.dgDesktop?.isDesktop === true
}

export function desktopBridge(): DgDesktopAPI | undefined {
  return typeof window === 'undefined' ? undefined : window.dgDesktop
}

export class DesktopPersistence implements PersistenceAdapter {
  load(): unknown | null {
    try {
      return desktopBridge()?.loadSync() ?? null
    } catch (error) {
      console.warn('[dg:storage] desktop load failed; starting empty', error)
      return null
    }
  }

  save(data: AppData): void {
    const bridge = desktopBridge()
    if (!bridge) throw new Error('Desktop storage is unavailable')
    bridge.saveSync(data)
  }

  clear(): void {
    desktopBridge()?.clearSync()
  }
}
