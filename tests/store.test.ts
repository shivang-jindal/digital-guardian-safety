import { describe, expect, it } from 'vitest'

import { ValidationError } from '../src/core/errors'
import { MemoryPersistence, type PersistenceAdapter } from '../src/core/persistence'
import { SafetyStore } from '../src/core/store'
import { emptyAppData, type AppData, type QuarantineRecord } from '../src/core/types'

class RawPersistence implements PersistenceAdapter {
  constructor(public value: unknown | null) {}
  load(): unknown | null {
    return this.value
  }
  save(): void {}
  clear(): void {
    this.value = null
  }
}

class FailingPersistence implements PersistenceAdapter {
  load(): unknown | null {
    return null
  }
  save(): void {
    throw new Error('disk full')
  }
  clear(): void {}
}

function makeStore() {
  let time = 1_000
  const persistence = new MemoryPersistence()
  const store = new SafetyStore({ persistence, clock: () => time })
  return { store, persistence, advance: (ms = 1) => (time += ms) }
}

function auditEntry(store: SafetyStore, action: string) {
  const entry = store.getState().audit.find((item) => item.action === action)
  if (!entry) throw new Error(`Missing audit entry ${action}`)
  return entry
}

describe('audited transactions', () => {
  it('appends one audit entry with before/after snapshots', () => {
    const { store } = makeStore()
    store.createWorkspace('Home')
    const audit = store.getState().audit
    expect(audit).toHaveLength(1)
    expect(audit[0].seq).toBe(1)
    expect(audit[0].action).toBe('workspace.created')
    expect(audit[0].before).toBeUndefined()
    expect((audit[0].after as { name: string }).name).toBe('Home')
  })

  it('keeps sequence numbers monotonic and unique', () => {
    const { store } = makeStore()
    const workspace = store.createWorkspace('Home')
    store.addActor(workspace.id, 'Owner', 'admin', 'system')
    store.addActor(workspace.id, 'User', 'user', 'system')
    const seqs = store.getState().audit.map((entry) => entry.seq)
    expect(seqs).toEqual([1, 2, 3])
  })

  it('does not commit when persistence fails', () => {
    const store = new SafetyStore({ persistence: new FailingPersistence() })
    expect(() => store.createWorkspace('Home')).toThrow('disk full')
    expect(store.getState().workspace).toBeNull()
    expect(store.getState().audit).toHaveLength(0)
  })
})

describe('persistence boundary', () => {
  it('round-trips state through the adapter', () => {
    const { store, persistence } = makeStore()
    store.createWorkspace('Home')
    const second = new SafetyStore({ persistence })
    expect(second.getState().workspace?.name).toBe('Home')
    expect(second.getState().audit).toHaveLength(1)
  })

  it('refuses corrupt stored data and starts empty', () => {
    const store = new SafetyStore({
      persistence: new RawPersistence({ schemaVersion: 1, workspace: 'not-an-object' }),
    })
    expect(store.getState().workspace).toBeNull()
    expect(store.getState().analyses).toEqual([])
  })

  it('refuses to hydrate invalid data', () => {
    const { store } = makeStore()
    expect(() => store.hydrate({ ...emptyAppData(), schemaVersion: 99 } as AppData)).toThrow(ValidationError)
  })

  it('clears the adapter and state on reset', () => {
    const { store, persistence } = makeStore()
    store.createWorkspace('Home')
    store.reset()
    expect(store.getState().workspace).toBeNull()
    expect(persistence.load()).toBeNull()
  })
})

describe('quarantine bookkeeping', () => {
  it('is idempotent for the same open label and path', () => {
    const { store } = makeStore()
    const workspace = store.createWorkspace('Home')
    const first = store.createQuarantine(workspace.id, 'Invoice', 'C:/tmp/invoice.pdf', 'unknown sender', '', 'system')
    const second = store.createQuarantine(workspace.id, ' invoice ', 'c:/tmp/invoice.pdf', 'again', '', 'system')
    expect(second.id).toBe(first.id)
    expect(store.getState().quarantines).toHaveLength(1)
  })

  it('walks pending → active → restored and records both snapshots', () => {
    const { store } = makeStore()
    const workspace = store.createWorkspace('Home')
    const record = store.createQuarantine(workspace.id, 'Invoice', 'C:/tmp/invoice.pdf', 'unknown', '', 'system')
    expect(record.status).toBe('pending')

    store.activateQuarantine(workspace.id, record.id, 'system')
    const activation = auditEntry(store, 'quarantine.activated')
    expect((activation.before as QuarantineRecord).status).toBe('pending')
    expect((activation.after as QuarantineRecord).status).toBe('active')

    store.restoreQuarantine(workspace.id, record.id, 'system')
    expect(store.getState().quarantines[0].status).toBe('restored')
    expect(store.getState().quarantines[0].restoredAt).toBeTypeOf('number')
    expect(() => store.restoreQuarantine(workspace.id, record.id, 'system')).toThrow(ValidationError)
    expect(() => store.failQuarantine(workspace.id, record.id, 'late failure', 'system')).toThrow(ValidationError)
  })

  it('records an explicit failure reason', () => {
    const { store } = makeStore()
    const workspace = store.createWorkspace('Home')
    const record = store.createQuarantine(workspace.id, 'Invoice', 'C:/tmp/invoice.pdf', 'unknown', '', 'system')
    store.failQuarantine(workspace.id, record.id, 'File was already deleted', 'system')
    expect(store.getState().quarantines[0].status).toBe('failed')
    expect(store.getState().quarantines[0].failureReason).toBe('File was already deleted')
  })
})

describe('settings', () => {
  it('audits policy changes with before/after tiers', () => {
    const { store } = makeStore()
    const workspace = store.createWorkspace('Home')
    store.setPolicyTier(workspace.id, 'quarantine', 'dual', 'system')
    const entry = auditEntry(store, 'settings.approval-tier')
    expect((entry.before as { policy: { tiers: Record<string, string> } }).policy.tiers.quarantine).toBe('review')
    expect((entry.after as { policy: { tiers: Record<string, string> } }).policy.tiers.quarantine).toBe('dual')
  })
})
