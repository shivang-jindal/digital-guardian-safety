/**
 * Validated export/restore with a non-destructive plan.
 *
 * A malformed or checksum-mismatched document is rejected before anything is
 * replaced. `planRestore` always reports a diff; the caller decides to apply.
 */

import { checksum } from './ids'
import { BACKUP_FORMAT, clone, SCHEMA_VERSION, type AppData, type BackupDocument } from './types'
import { validateBackupDocument, type ValidationReport } from './validation'

export interface RestorePlan {
  ok: boolean
  errors: string[]
  checksumValid: boolean
  validation: ValidationReport
  summary: Array<{ domain: string; before: number; after: number }>
  replaces?: AppData
}

const DOMAINS: Array<{ key: keyof AppData; label: string }> = [
  { key: 'actors', label: 'actors' },
  { key: 'analyses', label: 'analyses' },
  { key: 'quarantines', label: 'quarantines' },
  { key: 'approvals', label: 'approvals' },
  { key: 'audit', label: 'audit' },
]

export function createBackup(data: AppData, source: string, clock: () => number = Date.now): BackupDocument {
  const payload = clone(data)
  return {
    format: BACKUP_FORMAT,
    schemaVersion: SCHEMA_VERSION,
    exportedAt: clock(),
    source,
    domains: ['workspace', 'actors', 'analyses', 'quarantines', 'approvals', 'audit', 'settings', 'session'],
    data: payload,
    checksum: checksum(payload),
  }
}

export function planRestore(current: AppData, document: unknown): RestorePlan {
  const validation = validateBackupDocument(document)
  const errors: string[] = [...validation.errors]
  const doc = document as BackupDocument | null
  const checksumValid = Boolean(doc && validation.ok && checksum(doc.data) === doc.checksum)

  if (!validation.ok) errors.push('Restore blocked: the document failed shape validation')
  if (validation.ok && !checksumValid) errors.push('Restore blocked: checksum mismatch (corrupted or edited backup)')

  const summary = DOMAINS.map((domain) => ({
    domain: domain.label,
    before: Array.isArray(current[domain.key]) ? (current[domain.key] as unknown[]).length : 0,
    after: validation.ok && doc ? (doc.data[domain.key] as unknown[]).length : 0,
  }))

  const ok = errors.length === 0
  return {
    ok,
    errors,
    checksumValid,
    validation,
    summary,
    replaces: ok && doc ? clone(doc.data) : undefined,
  }
}

export function backupToJson(document: BackupDocument): string {
  return JSON.stringify(document, null, 2)
}

export function parseBackupJson(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}
