import { describe, expect, it } from 'vitest'

import { backupToJson, createBackup, parseBackupJson, planRestore } from '../src/core/backup'
import { checksum, idempotencyKey } from '../src/core/ids'
import { clone, emptyAppData, SCHEMA_VERSION } from '../src/core/types'
import { validateAppData, validateBackupDocument } from '../src/core/validation'

describe('domain defaults', () => {
  it('starts empty, local-only, with an approval tier for every action', () => {
    const data = emptyAppData()
    expect(data.schemaVersion).toBe(SCHEMA_VERSION)
    expect(data.workspace).toBeNull()
    expect(data.analyses).toEqual([])
    expect(data.settings.networkMode).toBe('local-only')
    expect(data.settings.policy.tiers.quarantine).toBe('review')
    expect(data.settings.policy.tiers['delete-evidence']).toBe('dual')
    expect(data.settings.policy.tiers['export-report']).toBe('auto')
  })

  it('clones without sharing references', () => {
    const data = emptyAppData()
    const copy = clone(data)
    copy.settings.networkMode = 'opt-in'
    expect(data.settings.networkMode).toBe('local-only')
  })
})

describe('storage-boundary validation', () => {
  it('accepts empty app data', () => {
    expect(validateAppData(emptyAppData()).ok).toBe(true)
  })

  it('rejects non-objects and unsupported schema versions', () => {
    expect(validateAppData(null).ok).toBe(false)
    expect(validateAppData('nope').ok).toBe(false)
    expect(validateAppData({ ...emptyAppData(), schemaVersion: 99 }).ok).toBe(false)
  })

  it('rejects unknown roles and invalid policy tiers', () => {
    const data = emptyAppData()
    data.actors.push({
      id: 'actor_1',
      workspaceId: 'ws_1',
      name: 'Bad role',
      role: 'superuser' as never,
      createdAt: 1,
    })
    expect(validateAppData(data).ok).toBe(false)

    const second = emptyAppData()
    second.settings.policy.tiers.quarantine = 'sometimes' as never
    expect(validateAppData(second).ok).toBe(false)
  })
})

describe('backup and restore plans', () => {
  it('round-trips a valid backup through JSON', () => {
    const data = emptyAppData()
    data.settings.networkMode = 'opt-in'
    const document = createBackup(data, 'test-workspace', () => 1234)
    expect(document.format).toBe('digital-guardian.backup')
    expect(document.exportedAt).toBe(1234)
    const parsed = parseBackupJson(backupToJson(document))
    expect(validateBackupDocument(parsed).ok).toBe(true)
    const plan = planRestore(emptyAppData(), parsed)
    expect(plan.ok).toBe(true)
    expect(plan.checksumValid).toBe(true)
    expect(plan.replaces?.settings.networkMode).toBe('opt-in')
  })

  it('rejects a checksum-mismatched document', () => {
    const document = createBackup(emptyAppData(), 'test-workspace')
    const tampered = { ...document, checksum: '00000000' }
    const plan = planRestore(emptyAppData(), tampered)
    expect(plan.ok).toBe(false)
    expect(plan.checksumValid).toBe(false)
    expect(plan.errors.join(' ')).toContain('checksum')
  })

  it('rejects malformed documents and unparsable JSON', () => {
    expect(planRestore(emptyAppData(), { format: 'nope' }).ok).toBe(false)
    expect(parseBackupJson('{not json')).toBeNull()
    expect(planRestore(emptyAppData(), parseBackupJson('{not json')).ok).toBe(false)
  })

  it('keeps checksums and idempotency keys deterministic', () => {
    expect(checksum({ a: 1 })).toBe(checksum({ a: 1 }))
    expect(checksum({ a: 1 })).not.toBe(checksum({ a: 2 }))
    expect(idempotencyKey('quarantine', 'ws', 'path')).toBe(idempotencyKey('quarantine', 'ws', 'path'))
    expect(idempotencyKey('quarantine', 'ws', 'path')).not.toBe(idempotencyKey('quarantine', 'ws', 'other'))
  })
})
