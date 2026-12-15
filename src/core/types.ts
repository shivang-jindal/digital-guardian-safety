/**
 * Domain model for Digital Guardian Safety.
 *
 * A local-first safety workbench: every observation is stored as an audited
 * record, every consequential action needs a gate, and no result is presented
 * as a guarantee. The model deliberately distinguishes 'inconclusive' and
 * 'unsupported' from 'pass' and 'fail'.
 */

export const SCHEMA_VERSION = 1
export const BACKUP_FORMAT = 'digital-guardian.backup'

export type NetworkMode = 'local-only' | 'opt-in'
export type Role = 'user' | 'admin'
export type Outcome = 'pass' | 'fail' | 'inconclusive' | 'unsupported'
export type AnalysisKind = 'message' | 'url' | 'claim' | 'privacy' | 'media'
export type ConsequenceAction =
  | 'quarantine'
  | 'restore-quarantine'
  | 'delete-evidence'
  | 'export-report'
  | 'change-policy'
export type ApprovalTier = 'auto' | 'review' | 'dual'
export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'executed'
export type AuditSource = 'local' | 'analysis' | 'restore'
export type QuarantineStatus = 'pending' | 'active' | 'restored' | 'failed'

export interface ApprovalPolicy {
  tiers: Record<ConsequenceAction, ApprovalTier>
}

export interface Workspace {
  id: string
  name: string
  createdAt: number
}

export interface Actor {
  id: string
  workspaceId: string
  name: string
  role: Role
  createdAt: number
}

/** One explicit observation supporting (or refusing) a result. */
export interface EvidenceItem {
  id: string
  title: string
  detail: string
  result: 'pass' | 'fail' | 'inconclusive'
}

/** A privacy-like pattern. Only masked text is ever stored. */
export interface Finding {
  id: string
  kind: 'ssn' | 'card' | 'email' | 'ip' | 'phone' | 'iban' | 'secret'
  label: string
  severity: 'low' | 'medium' | 'high'
  masked: string
  detail: string
}

/**
 * An audited analysis record. `inputPreview` is redacted/truncated: raw
 * pasted text (and especially detected secrets) is never persisted.
 */
export interface AnalysisRecord {
  id: string
  workspaceId: string
  kind: AnalysisKind
  title: string
  inputPreview: string
  outcome: Outcome
  confidence: number
  summary: string
  evidence: EvidenceItem[]
  findings: Finding[]
  recommendations: string[]
  limitations: string[]
  provider: string
  /**
   * True only when the user explicitly allowed a URL fetch for this run. The
   * fetch is SSRF-guarded and stays on this device; no AI or reputation
   * service is ever contacted.
   */
  networkUsed: boolean
  createdAt: number
  createdBy: string
}

/**
 * A reversible local quarantine *record*.
 *
 * No file is moved, renamed or deleted by this workbench: the record is a
 * bookkeeping entry that a human can act on. That limitation is stored with
 * the record so the UI can never imply a destructive automation happened.
 */
export interface QuarantineRecord {
  id: string
  workspaceId: string
  label: string
  originalPath: string
  reason: string
  status: QuarantineStatus
  idempotencyKey: string
  createdAt: number
  createdBy: string
  activatedAt?: number
  restoredAt?: number
  failureReason?: string
  note: string
}

export interface ApprovalRequest {
  id: string
  workspaceId: string
  action: ConsequenceAction
  targetId: string
  requestedBy: string
  createdAt: number
  status: ApprovalStatus
  approvals: string[]
  /** Parameters and the policy tier captured when the request was made. */
  payload?: Record<string, unknown>
  resolvedAt?: number
  executedAt?: number
}

export interface AuditEntry {
  seq: number
  workspaceId: string
  at: number
  actorId: string
  action: string
  targetType: string
  targetId: string
  detail: string
  before?: unknown
  after?: unknown
  source: AuditSource
}

export interface Settings {
  networkMode: NetworkMode
  policy: ApprovalPolicy
}

export interface SessionState {
  blockedAttempts: number
  lastProvider: string | null
}

export interface AppData {
  schemaVersion: number
  workspace: Workspace | null
  actors: Actor[]
  analyses: AnalysisRecord[]
  quarantines: QuarantineRecord[]
  approvals: ApprovalRequest[]
  audit: AuditEntry[]
  settings: Settings
  session: SessionState
}

export interface BackupDocument {
  format: typeof BACKUP_FORMAT
  schemaVersion: number
  exportedAt: number
  source: string
  domains: string[]
  data: AppData
  checksum: string
}

export function clone<T>(value: T): T {
  return structuredClone(value)
}

export function emptyAppData(): AppData {
  return {
    schemaVersion: SCHEMA_VERSION,
    workspace: null,
    actors: [],
    analyses: [],
    quarantines: [],
    approvals: [],
    audit: [],
    settings: {
      networkMode: 'local-only',
      policy: {
        tiers: {
          quarantine: 'review',
          'restore-quarantine': 'review',
          'delete-evidence': 'dual',
          'export-report': 'auto',
          'change-policy': 'review',
        },
      },
    },
    session: { blockedAttempts: 0, lastProvider: null },
  }
}
