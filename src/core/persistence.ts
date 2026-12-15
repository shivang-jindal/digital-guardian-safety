/** Persistence adapters. Data is validated by the store after loading. */

import type { AppData } from './types'

export interface PersistenceAdapter {
  load(): unknown | null
  save(data: AppData): void
  clear(): void
}

/** In-memory adapter for tests and ephemeral previews. */
export class MemoryPersistence implements PersistenceAdapter {
  private value: unknown | null = null

  load(): unknown | null {
    return this.value === null ? null : structuredClone(this.value)
  }

  save(data: AppData): void {
    this.value = structuredClone(data)
  }

  clear(): void {
    this.value = null
  }
}

/**
 * Browser persistence. Guarded so the same core can be imported in tests and
 * in Node, where `localStorage` does not exist.
 */
export class LocalStoragePersistence implements PersistenceAdapter {
  constructor(private readonly key = 'digital-guardian.safety.v1') {}

  private get storage(): Storage | null {
    return typeof localStorage === 'undefined' ? null : localStorage
  }

  load(): unknown | null {
    const storage = this.storage
    if (!storage) return null
    try {
      const raw = storage.getItem(this.key)
      return raw ? JSON.parse(raw) : null
    } catch (error) {
      // Corrupt data is refused by the store's validator; start empty rather
      // than crashing the app. The next successful save overwrites it.
      console.warn('[dg:storage] stored data was unreadable; starting empty', error)
      return null
    }
  }

  save(data: AppData): void {
    const storage = this.storage
    if (!storage) return
    storage.setItem(this.key, JSON.stringify(data))
  }

  clear(): void {
    this.storage?.removeItem(this.key)
  }
}
