/**
 * Local-first domain store.
 *
 * Every mutation goes through `transact`, which clones state, applies the
 * change, appends one append-only audit entry with before/after snapshots,
 * persists and only then commits and notifies subscribers. There is no silent
 * mutation path.
 */

import { NotFoundError, ValidationError } from './errors'
import { idempotencyKey, newId } from './ids'
import { LocalStoragePersistence, type PersistenceAdapter } from './persistence'
import { systemClock, type Clock } from './time'
import {
  clone,
  emptyAppData,
  type Actor,
  type AnalysisRecord,
  type AppData,
  type ApprovalRequest,
  type ApprovalTier,
  type AuditSource,
  type ConsequenceAction,
  type NetworkMode,
  type QuarantineRecord,
  type Role,
  type Workspace,
} from './types'
import { validateAppData } from './validation'

interface TransactOptions<T> {
  actorId: string
  workspaceId: string
  action: string
  targetType: string
  targetId: string
  detail: string
  source?: AuditSource
  mutate: (draft: AppData) => T
}

export interface StoreOptions {
  persistence?: PersistenceAdapter
  clock?: Clock
}

export class SafetyStore {
  private data: AppData
  private readonly listeners = new Set<() => void>()
  private readonly persistence: PersistenceAdapter
  private readonly clock: Clock

  constructor(options: StoreOptions = {}) {
    this.persistence = options.persistence ?? new LocalStoragePersistence()
    this.clock = options.clock ?? systemClock
    const loaded = this.persistence.load()
    const report = loaded === null ? null : validateAppData(loaded)
    this.data = report?.ok ? clone(loaded as AppData) : emptyAppData()
  }

  getState(): Readonly<AppData> {
    return this.data
  }

  subscribe(listener: () => void): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  private emit(): void {
    for (const listener of this.listeners) listener()
  }

  private snapshot(data: AppData, type: string, id: string): unknown | undefined {
    const table: Record<string, Array<{ id: string }>> = {
      workspace: data.workspace ? [data.workspace] : [],
      actor: data.actors,
      analysis: data.analyses,
      quarantine: data.quarantines,
      approval: data.approvals,
    }
    if (table[type]) return clone(table[type].find((entry) => entry.id === id))
    if (type === 'settings') return clone(data.settings)
    if (type === 'session') return clone(data.session)
    if (type === 'data') return clone(data)
    return undefined
  }

  private transact<T>(options: TransactOptions<T>): T {
    const draft = clone(this.data)
    const before = this.snapshot(this.data, options.targetType, options.targetId)
    const result = options.mutate(draft)
    const after = this.snapshot(draft, options.targetType, options.targetId)
    const seq = (draft.audit.at(-1)?.seq ?? 0) + 1
    draft.audit.push({
      seq,
      workspaceId: options.workspaceId,
      at: this.clock(),
      actorId: options.actorId,
      action: options.action,
      targetType: options.targetType,
      targetId: options.targetId,
      detail: options.detail,
      before,
      after,
      source: options.source ?? 'local',
    })
    // Persist before committing: if storage fails, live state must not change.
    this.persistence.save(draft)
    this.data = draft
    this.emit()
    return clone(result)
  }

  // ---- bootstrap / actors -------------------------------------------------

  createWorkspace(name: string, bootstrapActorId = 'system'): Workspace {
    const workspace: Workspace = {
      id: newId('ws'),
      name,
      createdAt: this.clock(),
    }
    this.transact({
      actorId: bootstrapActorId,
      workspaceId: workspace.id,
      action: 'workspace.created',
      targetType: 'workspace',
      targetId: workspace.id,
      detail: `Created workspace "${name}"`,
      mutate: (draft) => void (draft.workspace = workspace),
    })
    return workspace
  }

  addActor(workspaceId: string, name: string, role: Role, actorId: string): Actor {
    const actor: Actor = {
      id: newId('actor'),
      workspaceId,
      name,
      role,
      createdAt: this.clock(),
    }
    this.transact({
      actorId,
      workspaceId,
      action: 'actor.added',
      targetType: 'actor',
      targetId: actor.id,
      detail: `Added ${role} "${name}"`,
      mutate: (draft) => void draft.actors.push(actor),
    })
    return actor
  }

  // ---- analyses -----------------------------------------------------------

  recordAnalysis(record: AnalysisRecord): AnalysisRecord {
    if (this.data.analyses.some((entry) => entry.id === record.id)) {
      throw new ValidationError(`Analysis ${record.id} already exists`)
    }
    this.transact({
      actorId: record.createdBy,
      workspaceId: record.workspaceId,
      action: 'analysis.recorded',
      targetType: 'analysis',
      targetId: record.id,
      detail: `Recorded ${record.kind} analysis "${record.title}" (${record.outcome})`,
      source: 'analysis',
      mutate: (draft) => {
        draft.analyses.push(clone(record))
        draft.session.lastProvider = record.provider
      },
    })
    return clone(record)
  }

  deleteAnalysis(workspaceId: string, analysisId: string, actorId: string): void {
    this.transact({
      actorId,
      workspaceId,
      action: 'analysis.deleted',
      targetType: 'analysis',
      targetId: analysisId,
      detail: `Deleted analysis ${analysisId}`,
      mutate: (draft) => {
        const index = draft.analyses.findIndex((entry) => entry.id === analysisId)
        if (index === -1) throw new NotFoundError(`Analysis ${analysisId} not found`)
        draft.analyses.splice(index, 1)
      },
    })
  }

  // ---- quarantine bookkeeping --------------------------------------------

  createQuarantine(
    workspaceId: string,
    label: string,
    originalPath: string,
    reason: string,
    note: string,
    actorId: string,
  ): QuarantineRecord {
    const key = idempotencyKey('quarantine', workspaceId, originalPath.trim().toLowerCase(), label.trim().toLowerCase())
    const existing = this.data.quarantines.find(
      (entry) => entry.idempotencyKey === key && (entry.status === 'pending' || entry.status === 'active'),
    )
    if (existing) return clone(existing)

    const record: QuarantineRecord = {
      id: newId('quar'),
      workspaceId,
      label: label.trim(),
      originalPath: originalPath.trim(),
      reason: reason.trim(),
      status: 'pending',
      idempotencyKey: key,
      createdAt: this.clock(),
      createdBy: actorId,
      note: note.trim(),
    }
    this.transact({
      actorId,
      workspaceId,
      action: 'quarantine.created',
      targetType: 'quarantine',
      targetId: record.id,
      detail: `Quarantine record created for "${record.label}" (${record.originalPath})`,
      mutate: (draft) => void draft.quarantines.push(record),
    })
    return record
  }

  activateQuarantine(workspaceId: string, quarantineId: string, actorId: string): QuarantineRecord {
    let updated!: QuarantineRecord
    this.transact({
      actorId,
      workspaceId,
      action: 'quarantine.activated',
      targetType: 'quarantine',
      targetId: quarantineId,
      detail: 'Quarantine record marked active',
      mutate: (draft) => {
        const record = draft.quarantines.find((entry) => entry.id === quarantineId)
        if (!record) throw new NotFoundError(`Quarantine ${quarantineId} not found`)
        if (record.status !== 'pending') throw new ValidationError(`Quarantine is ${record.status}, not pending`)
        record.status = 'active'
        record.activatedAt = this.clock()
        updated = clone(record)
      },
    })
    return updated
  }

  restoreQuarantine(workspaceId: string, quarantineId: string, actorId: string): QuarantineRecord {
    let updated!: QuarantineRecord
    this.transact({
      actorId,
      workspaceId,
      action: 'quarantine.restored',
      targetType: 'quarantine',
      targetId: quarantineId,
      detail: 'Quarantine record marked restored',
      mutate: (draft) => {
        const record = draft.quarantines.find((entry) => entry.id === quarantineId)
        if (!record) throw new NotFoundError(`Quarantine ${quarantineId} not found`)
        if (record.status !== 'active') throw new ValidationError(`Quarantine is ${record.status}, not active`)
        record.status = 'restored'
        record.restoredAt = this.clock()
        updated = clone(record)
      },
    })
    return updated
  }

  failQuarantine(workspaceId: string, quarantineId: string, failureReason: string, actorId: string): QuarantineRecord {
    let updated!: QuarantineRecord
    this.transact({
      actorId,
      workspaceId,
      action: 'quarantine.failed',
      targetType: 'quarantine',
      targetId: quarantineId,
      detail: `Quarantine marked failed: ${failureReason}`,
      mutate: (draft) => {
        const record = draft.quarantines.find((entry) => entry.id === quarantineId)
        if (!record) throw new NotFoundError(`Quarantine ${quarantineId} not found`)
        if (record.status === 'restored') throw new ValidationError('A restored record cannot be marked failed')
        record.status = 'failed'
        record.failureReason = failureReason.trim()
        updated = clone(record)
      },
    })
    return updated
  }

  // ---- approvals ----------------------------------------------------------

  createApproval(
    workspaceId: string,
    action: ConsequenceAction,
    targetId: string,
    requestedBy: string,
    actorId: string,
    payload?: Record<string, unknown>,
  ): ApprovalRequest {
    const request: ApprovalRequest = {
      id: newId('appr'),
      workspaceId,
      action,
      targetId,
      requestedBy,
      createdAt: this.clock(),
      status: 'pending',
      approvals: [],
      payload: payload ? clone(payload) : undefined,
    }
    this.transact({
      actorId,
      workspaceId,
      action: 'approval.requested',
      targetType: 'approval',
      targetId: request.id,
      detail: `Approval requested for ${action} on ${targetId}`,
      mutate: (draft) => void draft.approvals.push(request),
    })
    return request
  }

  resolveApproval(
    workspaceId: string,
    requestId: string,
    approverId: string,
    approve: boolean,
    completed = false,
  ): ApprovalRequest {
    let resolved!: ApprovalRequest
    this.transact({
      actorId: approverId,
      workspaceId,
      action: approve ? 'approval.approved' : 'approval.rejected',
      targetType: 'approval',
      targetId: requestId,
      detail: approve ? `Approved by ${approverId}` : `Rejected by ${approverId}`,
      mutate: (draft) => {
        const request = draft.approvals.find((entry) => entry.id === requestId)
        if (!request) throw new NotFoundError(`Approval ${requestId} not found`)
        if (approve) {
          if (!request.approvals.includes(approverId)) request.approvals.push(approverId)
          if (completed) {
            request.status = 'approved'
            request.resolvedAt = this.clock()
          }
        } else {
          request.status = 'rejected'
          request.resolvedAt = this.clock()
        }
        resolved = clone(request)
      },
    })
    return resolved
  }

  markApprovalExecuted(workspaceId: string, requestId: string, actorId: string): void {
    this.transact({
      actorId,
      workspaceId,
      action: 'approval.executed',
      targetType: 'approval',
      targetId: requestId,
      detail: `Executed approval ${requestId}`,
      mutate: (draft) => {
        const request = draft.approvals.find((entry) => entry.id === requestId)
        if (!request) throw new NotFoundError(`Approval ${requestId} not found`)
        request.status = 'executed'
        request.executedAt = this.clock()
      },
    })
  }

  // ---- settings & session -------------------------------------------------

  setNetworkMode(workspaceId: string, mode: NetworkMode, actorId: string): void {
    this.transact({
      actorId,
      workspaceId,
      action: 'settings.network-mode',
      targetType: 'settings',
      targetId: 'settings',
      detail: `Network mode set to ${mode}`,
      mutate: (draft) => void (draft.settings.networkMode = mode),
    })
  }

  setPolicyTier(workspaceId: string, action: ConsequenceAction, tier: ApprovalTier, actorId: string): void {
    this.transact({
      actorId,
      workspaceId,
      action: 'settings.approval-tier',
      targetType: 'settings',
      targetId: 'settings',
      detail: `${action} now requires ${tier}`,
      mutate: (draft) => void (draft.settings.policy.tiers[action] = tier),
    })
  }

  recordNetworkBlocked(workspaceId: string, provider: string): void {
    this.transact({
      actorId: 'system',
      workspaceId,
      action: 'network.blocked',
      targetType: 'session',
      targetId: 'session',
      detail: `Blocked network use for ${provider}`,
      mutate: (draft) => {
        draft.session.blockedAttempts += 1
        draft.session.lastProvider = provider
      },
    })
  }

  // ---- lifecycle ----------------------------------------------------------

  replaceData(data: AppData, actorId: string, source: AuditSource = 'restore'): void {
    const next = clone(data)
    this.transact({
      actorId,
      workspaceId: next.workspace?.id ?? 'unknown',
      action: 'data.restored',
      targetType: 'data',
      targetId: 'data',
      detail: `Restored ${next.analyses.length} analyses and ${next.audit.length} audit entries`,
      source,
      mutate: (draft) => {
        Object.assign(draft, next)
      },
    })
  }

  reset(): void {
    this.data = emptyAppData()
    this.persistence.clear()
    this.emit()
  }

  hydrate(data: AppData, actorId = 'system'): void {
    const report = validateAppData(data)
    if (!report.ok) throw new ValidationError(`Refused to hydrate invalid data: ${report.errors.join('; ')}`)
    this.replaceData(data, actorId, 'restore')
  }
}
