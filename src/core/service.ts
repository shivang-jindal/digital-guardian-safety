/**
 * Workflow orchestration for Digital Guardian Safety.
 *
 * The service is the only place that combines store mutations with the local
 * verifier, the approval boundary and report generation. UI code calls this
 * API instead of mutating the store directly.
 */

import { analyzeClaim, analyzeMedia, analyzeMessage, type LocalAnalysis } from './analysis'
import { canApprove, canRequest, isSatisfied, tierFor, tierForRequest, approvalsNeeded } from './approval'
import { backupToJson, createBackup, parseBackupJson, planRestore, type RestorePlan } from './backup'
import { NotFoundError, PermissionError, ValidationError } from './errors'
import { newId } from './ids'
import { SafetyStore } from './store'
import { systemClock, type Clock } from './time'
import type {
  Actor,
  AnalysisKind,
  AnalysisRecord,
  ApprovalRequest,
  ApprovalTier,
  AuditEntry,
  ConsequenceAction,
  EvidenceItem,
  Finding,
  NetworkMode,
  Outcome,
  Role,
} from './types'
import { scanPrivacy, truncate, verifyUrl, previewUrl, type UrlFetcher } from './verifier'

export type AnalysisInput =
  | { kind: 'message'; text: string }
  | { kind: 'url'; url: string; allowFetch: boolean }
  | { kind: 'claim'; text: string }
  | { kind: 'privacy'; text: string }
  | { kind: 'media'; fileName: string; mimeType: string }

export interface Artifact {
  filename: string
  mime: string
  content: string
}

export interface ExecutionResult {
  ok: boolean
  detail: string
  action?: ConsequenceAction
  artifact?: Artifact
}

export interface ActionOutcome {
  executed: boolean
  detail: string
  request?: ApprovalRequest
  artifact?: Artifact
}

export interface BootstrapNames {
  workspace: string
  owner: string
  reviewer?: string
}

export interface BootstrapResult {
  workspaceId: string
  ownerId: string
  reviewerId: string
}

export interface ServiceOptions {
  store?: SafetyStore
  clock?: Clock
  urlFetcher?: UrlFetcher
}

export type ExportFormat = 'json' | 'markdown'

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

export class SafetyService {
  readonly store: SafetyStore
  readonly clock: Clock
  private readonly injectedFetcher?: UrlFetcher

  constructor(options: ServiceOptions = {}) {
    this.store = options.store ?? new SafetyStore()
    this.clock = options.clock ?? systemClock
    this.injectedFetcher = options.urlFetcher
  }

  // ---- context helpers ----------------------------------------------------

  private workspaceId(): string {
    const workspace = this.store.getState().workspace
    if (!workspace) throw new NotFoundError('Create a workspace first')
    return workspace.id
  }

  private actor(id: string): Actor {
    const actor = this.store.getState().actors.find((candidate) => candidate.id === id)
    if (!actor) throw new NotFoundError(`Actor ${id} not found`)
    return actor
  }

  private assertAdmin(actorId: string): Actor {
    const actor = this.actor(actorId)
    if (actor.role !== 'admin') throw new PermissionError(`${actor.name} is not an admin`)
    return actor
  }

  private assertCanRequest(actorId: string, action: ConsequenceAction): Actor {
    const actor = this.actor(actorId)
    if (!canRequest(actor.role, action)) throw new PermissionError(`${actor.role} cannot request ${action}`)
    return actor
  }

  private fetcher(): UrlFetcher | undefined {
    if (this.injectedFetcher) return this.injectedFetcher
    if (typeof window !== 'undefined' && window.dgDesktop?.fetchUrl) {
      return (url) => window.dgDesktop!.fetchUrl(url)
    }
    return undefined
  }

  // ---- setup --------------------------------------------------------------

  bootstrap(names: BootstrapNames): BootstrapResult {
    if (this.store.getState().workspace) throw new ValidationError('A workspace already exists')
    const workspace = this.store.createWorkspace(names.workspace.trim() || 'My safety workspace')
    const owner = this.store.addActor(workspace.id, names.owner.trim() || 'Owner', 'admin', 'system')
    const reviewer = this.store.addActor(
      workspace.id,
      names.reviewer?.trim() || 'Second reviewer',
      'admin',
      owner.id,
    )
    return { workspaceId: workspace.id, ownerId: owner.id, reviewerId: reviewer.id }
  }

  addActor(name: string, role: Role, actorId: string): Actor {
    this.assertAdmin(actorId)
    if (name.trim().length === 0) throw new ValidationError('A member name is required')
    return this.store.addActor(this.workspaceId(), name.trim(), role, actorId)
  }

  existingActors(): BootstrapResult | null {
    const state = this.store.getState()
    if (!state.workspace) return null
    const admins = state.actors.filter((actor) => actor.workspaceId === state.workspace!.id && actor.role === 'admin')
    if (admins.length === 0) return null
    return {
      workspaceId: state.workspace.id,
      ownerId: admins[0].id,
      reviewerId: admins[1]?.id ?? admins[0].id,
    }
  }

  seedDemo(): BootstrapResult {
    const existing = this.existingActors()
    if (existing) return existing
    const setup = this.bootstrap({ workspace: 'Demo safety workspace', owner: 'Alex (demo)', reviewer: 'Riley (demo)' })
    const { workspaceId, ownerId } = setup

    const messageText =
      'URGENT: your account will be suspended. Confirm your password and the one-time code, or pay the attached invoice.'
    const message = analyzeMessage(messageText)
    const messagePrivacy = scanPrivacy(messageText)
    this.store.recordAnalysis(
      this.composeRecord({
        workspaceId,
        actorId: ownerId,
        kind: 'message',
        title: 'Demo: urgent account message',
        inputPreview: messagePrivacy.maskedText,
        outcome: message.outcome,
        confidence: message.confidence,
        summary: message.summary,
        evidence: message.evidence,
        findings: messagePrivacy.findings,
        recommendations: [...message.recommendations, ...messagePrivacy.recommendations],
        limitations: [...message.limitations, ...messagePrivacy.limitations],
        provider: 'local-verifier',
        networkUsed: false,
      }),
    )

    const privacyText = 'Reach me at alex@example.invalid or 555-010-0199. Test card 4111 1111 1111 1111.'
    const privacy = scanPrivacy(privacyText)
    this.store.recordAnalysis(
      this.composeRecord({
        workspaceId,
        actorId: ownerId,
        kind: 'privacy',
        title: 'Demo: contact details in pasted text',
        inputPreview: privacy.maskedText,
        outcome: privacy.outcome,
        confidence: privacy.confidence,
        summary: privacy.summary,
        evidence: [
          {
            id: newId('ev'),
            title: 'Pattern scan',
            detail: `${privacy.findings.length} masked pattern(s) found in the pasted text.`,
            result: privacy.findings.length > 0 ? 'fail' : 'pass',
          },
        ],
        findings: privacy.findings,
        recommendations: privacy.recommendations,
        limitations: privacy.limitations,
        provider: 'local-verifier',
        networkUsed: false,
      }),
    )

    const claimText = 'This supplement is guaranteed to cure fatigue in 100% of people, doctors say.'
    const claim = analyzeClaim(claimText)
    const claimPrivacy = scanPrivacy(claimText)
    this.store.recordAnalysis(
      this.composeRecord({
        workspaceId,
        actorId: ownerId,
        kind: 'claim',
        title: 'Demo: unsourced health claim',
        inputPreview: claimPrivacy.maskedText,
        outcome: claim.outcome,
        confidence: claim.confidence,
        summary: claim.summary,
        evidence: claim.evidence,
        findings: claimPrivacy.findings,
        recommendations: claim.recommendations,
        limitations: claim.limitations,
        provider: 'local-verifier',
        networkUsed: false,
      }),
    )

    this.store.createQuarantine(
      workspaceId,
      'Suspicious invoice.pdf',
      'C:\\Users\\demo\\Downloads\\invoice.pdf',
      'Unexpected attachment from an unknown sender',
      'Demo record only: no file was moved or deleted.',
      ownerId,
    )
    return setup
  }

  // ---- analysis -----------------------------------------------------------

  private composeRecord(params: {
    workspaceId: string
    actorId: string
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
    networkUsed: boolean
  }): AnalysisRecord {
    return {
      id: newId('analysis'),
      workspaceId: params.workspaceId,
      kind: params.kind,
      title: truncate(params.title, 90),
      inputPreview: truncate(params.inputPreview),
      outcome: params.outcome,
      confidence: Math.max(0, Math.min(1, params.confidence)),
      summary: params.summary,
      evidence: params.evidence,
      findings: params.findings,
      recommendations: [...new Set(params.recommendations)],
      limitations: [...new Set(params.limitations)],
      provider: params.provider,
      networkUsed: params.networkUsed,
      createdAt: this.clock(),
      createdBy: params.actorId,
    }
  }

  async runAnalysis(input: AnalysisInput, actorId: string): Promise<AnalysisRecord> {
    this.actor(actorId)
    const workspaceId = this.workspaceId()
    const state = this.store.getState()

    if (input.kind === 'url') {
      const allowFetch = input.allowFetch && state.settings.networkMode === 'opt-in'
      if (input.allowFetch && state.settings.networkMode !== 'opt-in') {
        this.store.recordNetworkBlocked(workspaceId, 'url-fetch')
      }
      const verification = await verifyUrl(input.url, {
        allowFetch,
        fetcher: allowFetch ? this.fetcher() : undefined,
      })
      let host = input.url
      try {
        host = new URL(input.url).host || input.url
      } catch {
        host = truncate(input.url, 40)
      }
      const record = this.composeRecord({
        workspaceId,
        actorId,
        kind: 'url',
        title: `URL check: ${host}`,
        inputPreview: previewUrl(input.url),
        outcome: verification.outcome,
        confidence: verification.confidence,
        summary: verification.summary,
        evidence: verification.evidence,
        findings: [],
        recommendations: verification.recommendations,
        limitations: verification.limitations,
        provider: verification.networkUsed ? 'local-verifier+ssrf-fetch' : 'local-verifier',
        networkUsed: verification.networkUsed,
      })
      return this.store.recordAnalysis(record)
    }

    const local: LocalAnalysis =
      input.kind === 'message'
        ? analyzeMessage(input.text)
        : input.kind === 'claim'
          ? analyzeClaim(input.text)
          : input.kind === 'privacy'
            ? this.privacyLocal(input.text)
            : analyzeMedia(input.fileName, input.mimeType)
    const privacy = scanPrivacy(input.kind === 'media' ? `${input.fileName} ${input.mimeType}` : input.text)
    const record = this.composeRecord({
      workspaceId,
      actorId,
      kind: input.kind,
      title: local.title,
      inputPreview: privacy.maskedText,
      outcome: local.outcome,
      confidence: local.confidence,
      summary: local.summary,
      evidence: local.evidence,
      findings: privacy.findings,
      recommendations: [...local.recommendations, ...privacy.recommendations],
      limitations: [...local.limitations, ...privacy.limitations],
      provider: 'local-verifier',
      networkUsed: false,
    })
    return this.store.recordAnalysis(record)
  }

  private privacyLocal(text: string): LocalAnalysis {
    const scan = scanPrivacy(text)
    return {
      title: 'Privacy scan',
      outcome: scan.outcome,
      confidence: scan.confidence,
      summary: scan.summary,
      evidence: [
        {
          id: newId('ev'),
          title: 'Pattern scan',
          detail:
            scan.findings.length > 0
              ? `${scan.findings.length} masked pattern(s) matched.`
              : 'No known pattern matched.',
          result: scan.findings.length > 0 ? 'fail' : 'pass',
        },
      ],
      recommendations: scan.recommendations,
      limitations: scan.limitations,
    }
  }

  // ---- approvals ----------------------------------------------------------

  private findApproval(requestId: string): ApprovalRequest {
    const request = this.store.getState().approvals.find((entry) => entry.id === requestId)
    if (!request) throw new NotFoundError(`Approval ${requestId} not found`)
    return request
  }

  requestApproval(
    action: ConsequenceAction,
    targetId: string,
    requestedBy: string,
    payload?: Record<string, unknown>,
  ): { request: ApprovalRequest | null; tier: ApprovalTier } {
    const workspaceId = this.workspaceId()
    this.assertCanRequest(requestedBy, action)
    const policy = this.store.getState().settings.policy
    const tier = tierFor(policy, action)
    if (tier === 'auto') return { request: null, tier }
    const existing = this.store.getState().approvals.find(
      (candidate) =>
        candidate.workspaceId === workspaceId &&
        candidate.action === action &&
        candidate.targetId === targetId &&
        candidate.status === 'pending',
    )
    if (existing) return { request: existing, tier }
    // Freeze the policy tier with the request so a later settings change cannot
    // retroactively downgrade the control this action was approved under.
    const request = this.store.createApproval(workspaceId, action, targetId, requestedBy, requestedBy, {
      ...(payload ?? {}),
      policyTier: tier,
    })
    return { request, tier }
  }

  /** Request (or directly apply, for the auto tier) one consequential action. */
  requestAction(
    action: ConsequenceAction,
    targetId: string,
    actorId: string,
    payload?: Record<string, unknown>,
  ): ActionOutcome {
    const { request, tier } = this.requestApproval(action, targetId, actorId, payload)
    if (request) {
      return { executed: false, detail: `Approval requested (${tier} tier). Review it in Approvals.`, request }
    }
    const result = this.applyAction(action, targetId, actorId, payload ?? {})
    return { executed: true, detail: result.detail, artifact: result.artifact }
  }

  approve(requestId: string, approverId: string): { request: ApprovalRequest; satisfied: boolean } {
    const workspaceId = this.workspaceId()
    const approver = this.actor(approverId)
    if (!canApprove(approver)) throw new PermissionError(`${approver.name} cannot approve actions`)
    const request = this.findApproval(requestId)
    if (request.status !== 'pending') throw new ValidationError('This approval is already resolved')
    if (request.requestedBy === approverId) throw new PermissionError('You cannot approve your own request')
    if (request.approvals.includes(approverId)) throw new ValidationError('You already approved this request')
    const needed = approvalsNeeded(tierForRequest(request, this.store.getState().settings.policy))
    const completed = request.approvals.length + 1 >= needed
    const resolved = this.store.resolveApproval(workspaceId, requestId, approverId, true, completed)
    return { request: resolved, satisfied: isSatisfied(resolved, this.store.getState().settings.policy) }
  }

  reject(requestId: string, approverId: string): ApprovalRequest {
    const workspaceId = this.workspaceId()
    const approver = this.actor(approverId)
    if (!canApprove(approver)) throw new PermissionError(`${approver.name} cannot reject actions`)
    const request = this.findApproval(requestId)
    if (request.status !== 'pending') throw new ValidationError('This approval is already resolved')
    return this.store.resolveApproval(workspaceId, requestId, approverId, false)
  }

  pendingApprovals(): ApprovalRequest[] {
    const workspaceId = this.workspaceId()
    return this.store
      .getState()
      .approvals.filter(
        (request) =>
          request.workspaceId === workspaceId &&
          (request.status === 'pending' || (request.status === 'approved' && !request.executedAt)),
      )
  }

  executeApproval(requestId: string, actorId: string): ExecutionResult {
    this.assertAdmin(actorId)
    const request = this.findApproval(requestId)
    if (request.status === 'executed') throw new ValidationError('This approval has already been executed')
    if (request.status === 'rejected') throw new ValidationError('This approval was rejected')
    if (!isSatisfied(request, this.store.getState().settings.policy)) {
      throw new ValidationError('This approval is not satisfied yet')
    }
    const result = this.applyAction(request.action, request.targetId, actorId, request.payload ?? {})
    if (result.ok) this.store.markApprovalExecuted(request.workspaceId, request.id, actorId)
    return { ...result, action: request.action }
  }

  private applyAction(
    action: ConsequenceAction,
    targetId: string,
    actorId: string,
    payload: Record<string, unknown>,
  ): ExecutionResult {
    const workspaceId = this.workspaceId()
    switch (action) {
      case 'quarantine': {
        this.store.activateQuarantine(workspaceId, targetId, actorId)
        return { ok: true, detail: 'Quarantine record marked active' }
      }
      case 'restore-quarantine': {
        this.store.restoreQuarantine(workspaceId, targetId, actorId)
        return { ok: true, detail: 'Quarantine record marked restored' }
      }
      case 'delete-evidence': {
        this.store.deleteAnalysis(workspaceId, targetId, actorId)
        return { ok: true, detail: 'Analysis record deleted' }
      }
      case 'export-report': {
        const format: ExportFormat = payload.format === 'markdown' ? 'markdown' : 'json'
        const artifact = this.buildReportArtifact(targetId, format)
        return { ok: true, detail: `Prepared ${format} report`, artifact }
      }
      case 'change-policy': {
        const targetAction = payload.action
        const tier = payload.tier
        const actions: ConsequenceAction[] = [
          'quarantine',
          'restore-quarantine',
          'delete-evidence',
          'export-report',
          'change-policy',
        ]
        if (typeof targetAction !== 'string' || !actions.includes(targetAction as ConsequenceAction)) {
          throw new ValidationError('Approved policy change has no valid action')
        }
        if (tier !== 'auto' && tier !== 'review' && tier !== 'dual') {
          throw new ValidationError('Approved policy change has no valid tier')
        }
        this.store.setPolicyTier(workspaceId, targetAction as ConsequenceAction, tier, actorId)
        return { ok: true, detail: `${targetAction} now requires ${tier}` }
      }
    }
  }

  requestPolicyChange(action: ConsequenceAction, tier: ApprovalTier, actorId: string): ActionOutcome {
    this.assertAdmin(actorId)
    const policy = this.store.getState().settings.policy
    if (policy.tiers[action] === tier) throw new ValidationError(`${action} already requires ${tier}`)
    return this.requestAction('change-policy', `policy:${action}`, actorId, { action, tier })
  }

  // ---- quarantine ---------------------------------------------------------

  createQuarantine(label: string, originalPath: string, reason: string, note: string, actorId: string) {
    this.actor(actorId)
    if (label.trim().length === 0) throw new ValidationError('A quarantine label is required')
    if (originalPath.trim().length === 0) throw new ValidationError('An original path is required')
    return this.store.createQuarantine(this.workspaceId(), label, originalPath, reason, note, actorId)
  }

  markQuarantineFailed(quarantineId: string, reason: string, actorId: string) {
    this.actor(actorId)
    if (reason.trim().length === 0) throw new ValidationError('A failure reason is required')
    return this.store.failQuarantine(this.workspaceId(), quarantineId, reason, actorId)
  }

  requestQuarantineActivation(quarantineId: string, actorId: string): ActionOutcome {
    return this.requestAction('quarantine', quarantineId, actorId)
  }

  requestQuarantineRestore(quarantineId: string, actorId: string): ActionOutcome {
    return this.requestAction('restore-quarantine', quarantineId, actorId)
  }

  // ---- reports, backup, settings ------------------------------------------

  buildReportArtifact(analysisId: string, format: ExportFormat): Artifact {
    const state = this.store.getState()
    const analysis = state.analyses.find((entry) => entry.id === analysisId)
    if (!analysis) throw new NotFoundError(`Analysis ${analysisId} not found`)
    const workspace = state.workspace?.name ?? 'Unnamed workspace'
    const stamp = new Date(this.clock()).toISOString().slice(0, 10)
    const suffix = analysis.id.slice(-6)
    const base = `digital-guardian-${analysis.kind}-${stamp}-${suffix}`

    if (format === 'markdown') {
      const lines: string[] = [
        '# Digital Guardian Safety report',
        '',
        `- Workspace: ${workspace}`,
        `- Record: ${analysis.title}`,
        `- Kind: ${analysis.kind}`,
        `- Outcome: ${analysis.outcome}`,
        `- Confidence: ${analysis.confidence}`,
        `- Created: ${new Date(analysis.createdAt).toISOString()}`,
        `- Provider: ${analysis.provider}`,
        `- Network used for this run: ${analysis.networkUsed ? 'yes (explicitly opted-in, SSRF-guarded fetch)' : 'no'}`,
        '',
        '## Summary',
        '',
        analysis.summary,
        '',
        '## Evidence',
        '',
        '| Result | Check | Detail |',
        '| --- | --- | --- |',
        ...analysis.evidence.map(
          (entry) => `| ${entry.result} | ${entry.title.replace(/\|/g, '\\|')} | ${entry.detail.replace(/\|/g, '\\|')} |`,
        ),
        '',
        '## Privacy findings (masked)',
        '',
        ...(analysis.findings.length > 0
          ? analysis.findings.map(
              (finding) => `- **${finding.label}** (${finding.severity}): \`${finding.masked}\` - ${finding.detail}`,
            )
          : ['- None.']),
        '',
        '## Recommendations',
        '',
        ...(analysis.recommendations.length > 0 ? analysis.recommendations.map((entry) => `- ${entry}`) : ['- None.']),
        '',
        '## Limitations',
        '',
        ...analysis.limitations.map((entry) => `- ${entry}`),
        '',
        '> This report records a local heuristic result. It is not a guarantee that the item is safe or unsafe.',
      ]
      return {
        filename: `${base}.md`,
        mime: 'text/markdown',
        content: `${lines.join('\n')}\n`,
      }
    }

    const document = {
      format: 'digital-guardian.report',
      version: 1,
      exportedAt: new Date(this.clock()).toISOString(),
      workspace,
      analysis,
      notes: [
        'Privacy findings contain masked values only; raw secrets are never stored.',
        'This report records a local heuristic result, not a safety guarantee.',
      ],
    }
    return {
      filename: `${base}.json`,
      mime: 'application/json',
      content: `${JSON.stringify(document, null, 2)}\n`,
    }
  }

  requestReportExport(analysisId: string, format: ExportFormat, actorId: string): ActionOutcome {
    return this.requestAction('export-report', analysisId, actorId, { format })
  }

  requestEvidenceDeletion(analysisId: string, actorId: string): ActionOutcome {
    return this.requestAction('delete-evidence', analysisId, actorId)
  }

  setNetworkMode(mode: NetworkMode, actorId: string): void {
    this.assertAdmin(actorId)
    this.store.setNetworkMode(this.workspaceId(), mode, actorId)
  }

  exportBackup(): string {
    const state = this.store.getState()
    return backupToJson(createBackup(state, state.workspace?.name ?? 'digital-guardian', this.clock))
  }

  restoreFromJson(text: string, actorId: string, apply: boolean): RestorePlan {
    const document = parseBackupJson(text)
    const plan = planRestore(this.store.getState(), document)
    if (apply && plan.ok && plan.replaces) {
      this.actor(actorId)
      this.store.replaceData(plan.replaces, actorId)
    }
    return plan
  }

  timeline(targetType?: string): AuditEntry[] {
    return this.store
      .getState()
      .audit.filter((entry) => (targetType ? entry.targetType === targetType : true))
      .slice()
      .sort((a, b) => a.seq - b.seq)
  }

  securitySummary() {
    const state = this.store.getState()
    return {
      networkMode: state.settings.networkMode,
      blockedAttempts: state.session.blockedAttempts,
      fetcherAvailable: this.fetcher() !== undefined,
      lastProvider: state.session.lastProvider,
      isDesktop: typeof window !== 'undefined' && window.dgDesktop?.isDesktop === true,
    }
  }

  clearAll(): void {
    this.store.reset()
  }

  describeError(error: unknown): string {
    return messageOf(error)
  }
}
