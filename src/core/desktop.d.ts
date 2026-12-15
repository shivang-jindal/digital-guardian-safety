/**
 * Typed surface of the Electron preload bridge (window.dgDesktop).
 * The renderer never receives Node or filesystem access; every capability is
 * a narrow named message handled by the main process.
 */

export interface DesktopUrlFetchResponse {
  ok: boolean
  status?: number
  finalUrl?: string
  contentType?: string
  text?: string
  truncated?: boolean
  error?: string
}

export interface DesktopSaveResult {
  ok: boolean
  path?: string
  canceled?: boolean
  error?: string
}

export interface DgDesktopAPI {
  isDesktop: boolean
  loadSync: () => unknown
  saveSync: (data: unknown) => void
  clearSync: () => void
  fetchUrl: (url: string) => Promise<DesktopUrlFetchResponse>
  saveReport: (filename: string, content: string) => Promise<DesktopSaveResult>
}

declare global {
  interface Window {
    dgDesktop?: DgDesktopAPI
  }
}
