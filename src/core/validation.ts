/**
 * Runtime validation at the storage boundary.
 *
 * Loaded JSON, restored backups and IPC payloads are all untrusted: they are
 * checked for shape and known enum values before the store will use them.
 */

import {
  BACKUP_FORMAT,
  SCHEMA_VERSION,
  type AnalysisKind,
  type AppData,
  type ApprovalStatus,
  type ApprovalTier,
  type AuditSource,
  type BackupDocument,
  type ConsequenceAction,
  type NetworkMode,
  type Outcome,
  type QuarantineStatus,
  type Role,
} from './types'

export interface ValidationReport {
  ok: boolean
  errors: string[]
}

const ROLES: Role[] = ['user', 'admin']
const NETWORK_MODES: NetworkMode[] = ['local-only', 'opt-in']
const OUTCOMES: Outcome[] = ['pass', 'fail', 'inconclusive', 'unsupported']
const ANALYSIS_KINDS: AnalysisKind[] = ['message', 'url', 'claim', 'privacy', 'media']
const ACTIONS: ConsequenceAction[] = [
  'quarantine',
  'restore-quarantine',
  'delete-evidence',
  'export-report',
  'change-policy',
]
const TIERS: ApprovalTier[] = ['auto', 'review', 'dual']
const APPROVAL_STATUSES: ApprovalStatus[] = ['pending', 'approved', 'rejected', 'executed']
const QUARANTINE_STATUSES: QuarantineStatus[] = ['pending', 'active', 'restored', 'failed']
const AUDIT_SOURCES: AuditSource[] = ['local', 'analysis', 'restore']
const FINDING_KINDS = ['ssn', 'card', 'email', 'ip', 'phone', 'iban', 'secret']
const SEVERITIES = ['low', 'medium', 'high']
const EVIDENCE_RESULTS = ['pass', 'fail', 'inconclusive']

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isString(value: unknown): value is string {
  return typeof value === 'string'
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value)
}

function field(report: ValidationReport, record: Record<string, unknown>, key: string, path: string): unknown {
  if (!(key in record)) report.errors.push(`${path}.${key} is missing`)
  return record[key]
}

function stringField(report: ValidationReport, record: Record<string, unknown>, key: string, path: string): string {
  const value = field(report, record, key, path)
  if (!isString(value)) report.errors.push(`${path}.${key} must be a string`)
  return isString(value) ? value : ''
}

function numberField(report: ValidationReport, record: Record<string, unknown>, key: string, path: string): number {
  const value = field(report, record, key, path)
  if (!isFiniteNumber(value)) report.errors.push(`${path}.${key} must be a finite number`)
  return isFiniteNumber(value) ? value : 0
}

function booleanField(report: ValidationReport, record: Record<string, unknown>, key: string, path: string): boolean {
  const value = field(report, record, key, path)
  if (typeof value !== 'boolean') report.errors.push(`${path}.${key} must be a boolean`)
  return value === true
}

function enumField(
  report: ValidationReport,
  record: Record<string, unknown>,
  key: string,
  path: string,
  allowed: readonly string[],
): string {
  const value = stringField(report, record, key, path)
  if (!allowed.includes(value)) report.errors.push(`${path}.${key} "${value}" is not a known value`)
  return value
}

function listField(
  report: ValidationReport,
  record: Record<string, unknown>,
  key: string,
  path: string,
  validate: (item: unknown, itemPath: string, report: ValidationReport) => void,
): unknown[] {
  const value = field(report, record, key, path)
  if (!Array.isArray(value)) {
    report.errors.push(`${path}.${key} must be an array`)
    return []
  }
  value.forEach((item, index) => validate(item, `${path}.${key}[${index}]`, report))
  return value
}

function stringListField(report: ValidationReport, record: Record<string, unknown>, key: string, path: string): void {
  listField(report, record, key, path, (item, itemPath, r) => {
    if (!isString(item)) r.errors.push(`${itemPath} must be a string`)
  })
}

function validateRecord(
  value: unknown,
  path: string,
  report: ValidationReport,
  checks: (record: Record<string, unknown>, path: string, report: ValidationReport) => void,
): void {
  if (!isRecord(value)) {
    report.errors.push(`${path} must be an object`)
    return
  }
  checks(value, path, report)
}

function validateWorkspace(value: unknown, path: string, report: ValidationReport): void {
  if (value === null) return
  validateRecord(value, path, report, (rec, p, r) => {
    stringField(r, rec, 'id', p)
    stringField(r, rec, 'name', p)
    numberField(r, rec, 'createdAt', p)
  })
}

function validateAnalyses(report: ValidationReport, value: Record<string, unknown>): void {
  listField(report, value, 'analyses', 'data', (item, path, r) =>
    validateRecord(item, path, r, (rec, p, rr) => {
      stringField(rr, rec, 'id', p)
      stringField(rr, rec, 'workspaceId', p)
      enumField(rr, rec, 'kind', p, ANALYSIS_KINDS)
      stringField(rr, rec, 'title', p)
      stringField(rr, rec, 'inputPreview', p)
      enumField(rr, rec, 'outcome', p, OUTCOMES)
      const confidence = numberField(rr, rec, 'confidence', p)
      if (confidence < 0 || confidence > 1) rr.errors.push(`${p}.confidence must be between 0 and 1`)
      stringField(rr, rec, 'summary', p)
      listField(rr, rec, 'evidence', p, (entry, entryPath, er) =>
        validateRecord(entry, entryPath, er, (e, ep, err) => {
          stringField(err, e, 'id', ep)
          stringField(err, e, 'title', ep)
          stringField(err, e, 'detail', ep)
          enumField(err, e, 'result', ep, EVIDENCE_RESULTS)
        }),
      )
      listField(rr, rec, 'findings', p, (entry, entryPath, er) =>
        validateRecord(entry, entryPath, er, (f, fp, err) => {
          stringField(err, f, 'id', fp)
          enumField(err, f, 'kind', fp, FINDING_KINDS)
          stringField(err, f, 'label', fp)
          enumField(err, f, 'severity', fp, SEVERITIES)
          stringField(err, f, 'masked', fp)
          stringField(err, f, 'detail', fp)
        }),
      )
      stringListField(rr, rec, 'recommendations', p)
      stringListField(rr, rec, 'limitations', p)
      stringField(rr, rec, 'provider', p)
      booleanField(rr, rec, 'networkUsed', p)
      numberField(rr, rec, 'createdAt', p)
      stringField(rr, rec, 'createdBy', p)
    }),
  )
}

function validateQuarantines(report: ValidationReport, value: Record<string, unknown>): void {
  listField(report, value, 'quarantines', 'data', (item, path, r) =>
    validateRecord(item, path, r, (rec, p, rr) => {
      stringField(rr, rec, 'id', p)
      stringField(rr, rec, 'workspaceId', p)
      stringField(rr, rec, 'label', p)
      stringField(rr, rec, 'originalPath', p)
      stringField(rr, rec, 'reason', p)
      enumField(rr, rec, 'status', p, QUARANTINE_STATUSES)
      const key = stringField(rr, rec, 'idempotencyKey', p)
      if (key.length === 0) rr.errors.push(`${p}.idempotencyKey cannot be empty`)
      numberField(rr, rec, 'createdAt', p)
      stringField(rr, rec, 'createdBy', p)
      stringField(rr, rec, 'note', p)
    }),
  )
}

function validateApprovals(report: ValidationReport, value: Record<string, unknown>): void {
  listField(report, value, 'approvals', 'data', (item, path, r) =>
    validateRecord(item, path, r, (rec, p, rr) => {
      stringField(rr, rec, 'id', p)
      stringField(rr, rec, 'workspaceId', p)
      enumField(rr, rec, 'action', p, ACTIONS)
      stringField(rr, rec, 'targetId', p)
      stringField(rr, rec, 'requestedBy', p)
      numberField(rr, rec, 'createdAt', p)
      enumField(rr, rec, 'status', p, APPROVAL_STATUSES)
      listField(rr, rec, 'approvals', p, (approver, approverPath, ar) => {
        if (!isString(approver)) ar.errors.push(`${approverPath} must be a string`)
      })
      if (rec.payload !== undefined && !isRecord(rec.payload)) rr.errors.push(`${p}.payload must be an object when present`)
    }),
  )
}

function validateAudit(report: ValidationReport, value: Record<string, unknown>): void {
  listField(report, value, 'audit', 'data', (item, path, r) =>
    validateRecord(item, path, r, (rec, p, rr) => {
      numberField(rr, rec, 'seq', p)
      stringField(rr, rec, 'workspaceId', p)
      numberField(rr, rec, 'at', p)
      stringField(rr, rec, 'actorId', p)
      stringField(rr, rec, 'action', p)
      stringField(rr, rec, 'targetType', p)
      stringField(rr, rec, 'targetId', p)
      stringField(rr, rec, 'detail', p)
      enumField(rr, rec, 'source', p, AUDIT_SOURCES)
    }),
  )
}

export function validateAppData(value: unknown): ValidationReport {
  const report: ValidationReport = { ok: false, errors: [] }

  if (!isRecord(value)) {
    report.errors.push('data must be an object')
    return report
  }

  const version = numberField(report, value, 'schemaVersion', 'data')
  if (version !== SCHEMA_VERSION) report.errors.push(`schemaVersion ${version} is not supported`)

  validateWorkspace(value.workspace, 'data.workspace', report)

  listField(report, value, 'actors', 'data', (item, path, r) =>
    validateRecord(item, path, r, (rec, p, rr) => {
      stringField(rr, rec, 'id', p)
      stringField(rr, rec, 'workspaceId', p)
      stringField(rr, rec, 'name', p)
      enumField(rr, rec, 'role', p, ROLES)
      numberField(rr, rec, 'createdAt', p)
    }),
  )

  validateAnalyses(report, value)
  validateQuarantines(report, value)
  validateApprovals(report, value)
  validateAudit(report, value)

  validateRecord(value.settings, 'data.settings', report, (rec, p, rr) => {
    enumField(rr, rec, 'networkMode', p, NETWORK_MODES)
    validateRecord(rec.policy, `${p}.policy`, rr, (policy, pp, pr) => {
      validateRecord(policy.tiers, `${pp}.tiers`, pr, (tiers, tp, tr) => {
        for (const action of ACTIONS) {
          enumField(tr, tiers, action, tp, TIERS)
        }
      })
    })
  })

  validateRecord(value.session, 'data.session', report, (rec, p, rr) => {
    numberField(rr, rec, 'blockedAttempts', p)
    const provider = field(rr, rec, 'lastProvider', p)
    if (provider !== null && !isString(provider)) rr.errors.push(`${p}.lastProvider must be a string or null`)
  })

  report.ok = report.errors.length === 0
  return report
}

export function validateBackupDocument(value: unknown): ValidationReport {
  const report: ValidationReport = { ok: false, errors: [] }
  if (!isRecord(value)) {
    report.errors.push('backup must be an object')
    return report
  }
  if (value.format !== BACKUP_FORMAT) report.errors.push('backup format is not recognised')
  const backupVersion = numberField(report, value, 'schemaVersion', 'backup')
  if (backupVersion !== SCHEMA_VERSION) report.errors.push(`backup schemaVersion ${backupVersion} is not supported`)
  numberField(report, value, 'exportedAt', 'backup')
  stringField(report, value, 'source', 'backup')
  stringField(report, value, 'checksum', 'backup')
  if (!Array.isArray(value.domains)) report.errors.push('backup.domains must be an array')

  const dataReport = validateAppData(value.data)
  for (const error of dataReport.errors) report.errors.push(`data: ${error}`)

  report.ok = report.errors.length === 0
  return report
}

export function asAppData(value: unknown): AppData {
  const report = validateAppData(value)
  if (!report.ok) throw new Error(`Invalid application data: ${report.errors.join('; ')}`)
  return value as AppData
}

export function asBackupDocument(value: unknown): BackupDocument {
  const report = validateBackupDocument(value)
  if (!report.ok) throw new Error(`Invalid backup: ${report.errors.join('; ')}`)
  return value as BackupDocument
}
