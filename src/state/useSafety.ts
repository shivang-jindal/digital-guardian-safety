import { useSyncExternalStore } from 'react'

import { DesktopPersistence, isDesktopAvailable } from '../core/desktopPersistence'
import { LocalStoragePersistence } from '../core/persistence'
import { SafetyService } from '../core/service'
import { SafetyStore } from '../core/store'

/**
 * One service instance for the session. The Electron shell provides
 * file-backed persistence; a plain browser falls back to localStorage. The
 * store stays the single source of truth in both cases.
 */
const persistence = isDesktopAvailable() ? new DesktopPersistence() : new LocalStoragePersistence()

export const service = new SafetyService({
  store: new SafetyStore({ persistence }),
})

export function useSafety() {
  const state = useSyncExternalStore(
    (listener) => service.store.subscribe(listener),
    () => service.store.getState(),
    () => service.store.getState(),
  )
  return { service, state }
}
