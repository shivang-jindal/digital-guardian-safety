import { useState, type ChangeEvent, type ReactNode } from 'react'

import { approvalsNeeded, isSatisfied, tierForRequest } from '../core/approval'
import type { RestorePlan } from '../core/backup'
import { isDesktopAvailable } from '../core/desktopPersistence'
import type { AnalysisInput, Artifact, ExportFormat } from '../core/service'
import type {
  AnalysisKind,
  AnalysisRecord,
  AppData,
  ApprovalRequest,
  ApprovalTier,
  ConsequenceAction,
  NetworkMode,
  QuarantineRecord,
  Role,
} from '../core/types'
import { service, useSafety } from '../state/useSafety'

type Tab = 'dashboard' | 'verify' | 'quarantine' | 'approvals' | 'audit' | 'settings'
type Notice = { kind: 'info' | 'error'; text: string }
type Notify = (kind: Notice['kind'], text: string) => void

const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'verify', label: 'Verify' },
  { id: 'quarantine', label: 'Quarantine' },
  { id: 'approvals', label: 'Approvals' },
  { id: 'audit', label: 'Audit trail' },
  { id: 'settings', label: 'Settings' },
]

const ACTIONS: ConsequenceAction[] = [
  'quarantine',
  'restore-quarantine',
  'delete-evidence',
  'export-report',
  'change-policy',
]
const TIERS: ApprovalTier[] = ['auto', 'review', 'dual']
const KINDS: AnalysisKind[] = ['message', 'url', 'claim', 'privacy', 'media']

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function formatTime(at: number): string {
  return new Date(at).toLocaleString()
}

async function saveArtifact(artifact: Artifact): Promise<string> {
  if (isDesktopAvailable() && window.dgDesktop) {
    const result = await window.dgDesktop.saveReport(artifact.filename, artifact.content)
    if (result.ok) return `Saved ${artifact.filename} to ${result.path ?? 'disk'}`
    if (result.canceled) return 'Save cancelled'
    return `Could not save ${artifact.filename}: ${result.error ?? 'unknown error'}`
  }
  const blob = new Blob([artifact.content], { type: artifact.mime })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = artifact.filename
  anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  return `Downloaded ${artifact.filename}`
}

function Card({ title, subtitle, children }: { title: string; subtitle?: string; children: ReactNode }) {
  return (
    <section className="card">
      <header className="card-head">
        <h2>{title}</h2>
        {subtitle && <p className="muted">{subtitle}</p>}
      </header>
      <div className="card-body">{children}</div>
    </section>
  )
}

type Tone = 'neutral' | 'good' | 'warn' | 'bad'

function Badge({ children, tone = 'neutral' }: { children: ReactNode; tone?: Tone }) {
  return <span className={`badge badge-${tone}`}>{children}</span>
}

function OutcomeBadge({ outcome }: { outcome: AnalysisRecord['outcome'] }) {
  const tone: Tone = outcome === 'pass' ? 'good' : outcome === 'fail' ? 'bad' : outcome === 'inconclusive' ? 'warn' : 'neutral'
  return <Badge tone={tone}>{outcome}</Badge>
}

function QuarantineBadge({ status }: { status: QuarantineRecord['status'] }) {
  const tone: Tone = status === 'active' ? 'warn' : status === 'restored' ? 'good' : status === 'failed' ? 'bad' : 'neutral'
  return <Badge tone={tone}>{status}</Badge>
}

function ApprovalBadge({ request, state }: { request: ApprovalRequest; state: AppData }) {
  if (request.status === 'rejected') return <Badge tone="bad">rejected</Badge>
  if (request.status === 'executed') return <Badge tone="good">executed</Badge>
  if (isSatisfied(request, state.settings.policy)) return <Badge tone="good">ready to execute</Badge>
  const needed = approvalsNeeded(tierForRequest(request, state.settings.policy))
  return <Badge tone="warn">{request.approvals.length}/{needed} approvals</Badge>
}

function Toast({ notice, onDismiss }: { notice: Notice; onDismiss: () => void }) {
  return (
    <div className={`toast toast-${notice.kind}`} role={notice.kind === 'error' ? 'alert' : 'status'}>
      {notice.text}
      <button className="toast-close" onClick={onDismiss} type="button" aria-label="Dismiss">
        ×
      </button>
    </div>
  )
}

function ConfidenceBar({ value }: { value: number }) {
  const percent = Math.round(Math.max(0, Math.min(1, value)) * 100)
  return (
    <div className="confidence" title={`${percent}% confidence`}>
      <div className="confidence-track">
        <div className="confidence-fill" style={{ width: `${percent}%` }} />
      </div>
      <span className="muted small">{percent}% confidence</span>
    </div>
  )
}

function targetLabel(state: AppData, request: ApprovalRequest): string {
  if (request.action === 'change-policy') {
    return `policy: ${String(request.payload?.action ?? '?')} → ${String(request.payload?.tier ?? '?')}`
  }
  const analysis = state.analyses.find((entry) => entry.id === request.targetId)
  if (analysis) return analysis.title
  const quarantine = state.quarantines.find((entry) => entry.id === request.targetId)
  if (quarantine) return quarantine.label
  return request.targetId
}

export function App() {
  // Subscribing re-renders the tree on every audited store transaction.
  const { state } = useSafety()
  const [tab, setTab] = useState<Tab>('dashboard')
  const [selectedActorId, setSelectedActorId] = useState('')
  const [selectedAnalysisId, setSelectedAnalysisId] = useState<string | null>(null)
  const [notice, setNotice] = useState<Notice | null>(null)

  // Derive a valid actor each render: after Clear all + re-bootstrap the old id
  // no longer exists, so fall back to the first current actor.
  const actorId = state.actors.some((actor) => actor.id === selectedActorId)
    ? selectedActorId
    : (state.actors[0]?.id ?? '')
  const notify: Notify = (kind, text) => setNotice({ kind, text })

  if (!state.workspace) {
    return (
      <div className="app-shell">
        <Onboarding onDone={(text) => notify('info', text)} />
        {notice && <Toast notice={notice} onDismiss={() => setNotice(null)} />}
      </div>
    )
  }

  const openAnalysis = (id: string) => {
    setSelectedAnalysisId(id)
    setTab('verify')
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            DG
          </div>
          <div>
            <h1>Digital Guardian Safety</h1>
            <p className="subtitle">Local-first verification workbench · {state.workspace.name}</p>
          </div>
        </div>
        <div className="topbar-right">
          <label className="actor-picker">
            <span>Acting as</span>
            <select value={actorId} onChange={(event) => setSelectedActorId(event.target.value)}>
              {state.actors.map((actor) => (
                <option key={actor.id} value={actor.id}>
                  {actor.name} · {actor.role}
                </option>
              ))}
            </select>
          </label>
          <Badge tone={state.settings.networkMode === 'local-only' ? 'good' : 'warn'}>
            {state.settings.networkMode === 'local-only' ? 'Local-only' : 'Opt-in network'}
          </Badge>
        </div>
      </header>

      <nav className="tabs" aria-label="Sections">
        {TABS.map((item) => (
          <button
            key={item.id}
            className={tab === item.id ? 'tab active' : 'tab'}
            aria-current={tab === item.id ? 'page' : undefined}
            onClick={() => setTab(item.id)}
            type="button"
          >
            {item.label}
          </button>
        ))}
      </nav>

      <main className="content">
        {tab === 'dashboard' && (
          <Dashboard state={state} onOpen={openAnalysis} onNavigate={setTab} />
        )}
        {tab === 'verify' && (
          <VerifyView
            state={state}
            actorId={actorId}
            notify={notify}
            selectedAnalysisId={selectedAnalysisId}
            onSelect={setSelectedAnalysisId}
          />
        )}
        {tab === 'quarantine' && <QuarantineView state={state} actorId={actorId} notify={notify} />}
        {tab === 'approvals' && <ApprovalsView state={state} actorId={actorId} notify={notify} />}
        {tab === 'audit' && <AuditView state={state} />}
        {tab === 'settings' && <SettingsView state={state} actorId={actorId} notify={notify} />}
      </main>

      {notice && <Toast notice={notice} onDismiss={() => setNotice(null)} />}
    </div>
  )
}

function Onboarding({ onDone }: { onDone: (text: string) => void }) {
  const [workspace, setWorkspace] = useState('My safety workspace')
  const [owner, setOwner] = useState('Owner')
  const [reviewer, setReviewer] = useState('Second reviewer')

  return (
    <div className="onboarding">
      <div className="onboarding-head">
        <div className="brand-mark large" aria-hidden="true">
          DG
        </div>
        <h1>Digital Guardian Safety</h1>
        <p className="muted">
          A local-first workbench for suspicious messages, links, claims and privacy leaks. Nothing leaves this device
          unless you explicitly allow a guarded URL fetch.
        </p>
      </div>
      <Card
        title="Set up a workspace"
        subtitle="Two admin actors are created so approval gates work; you still cannot approve your own request."
      >
        <div className="form-grid">
          <label>
            Workspace name
            <input value={workspace} onChange={(event) => setWorkspace(event.target.value)} />
          </label>
          <label>
            Your name (admin)
            <input value={owner} onChange={(event) => setOwner(event.target.value)} />
          </label>
          <label>
            Second reviewer (admin)
            <input value={reviewer} onChange={(event) => setReviewer(event.target.value)} />
          </label>
        </div>
        <div className="row gap wrap">
          <button
            className="primary"
            type="button"
            onClick={() => {
              service.bootstrap({ workspace, owner, reviewer })
              onDone('Workspace created. Run your first local verification.')
            }}
          >
            Create workspace
          </button>
          <button
            type="button"
            onClick={() => {
              service.seedDemo()
              onDone('Demo workspace loaded with sample analyses and a quarantine record.')
            }}
          >
            Load demo data
          </button>
        </div>
      </Card>
      <p className="fineprint">
        This build is a local workbench, not antivirus, not a SOC, not a guarantee that content is safe. It cannot move
        files for you, detect deepfakes, or provide a kernel-level protection driver.
      </p>
    </div>
  )
}

function Dashboard({
  state,
  onOpen,
  onNavigate,
}: {
  state: AppData
  onOpen: (id: string) => void
  onNavigate: (tab: Tab) => void
}) {
  const activeQuarantine = state.quarantines.filter((entry) => entry.status === 'active' || entry.status === 'pending')
  const pending = state.approvals.filter((request) => request.status === 'pending')
  const recent = state.analyses.slice().sort((a, b) => b.createdAt - a.createdAt).slice(0, 5)

  return (
    <div className="stack">
      <div className="stat-grid">
        <div className="stat">
          <span>Analyses</span>
          <strong>{state.analyses.length}</strong>
        </div>
        <div className="stat">
          <span>Quarantine records</span>
          <strong>{activeQuarantine.length}</strong>
        </div>
        <div className="stat">
          <span>Pending approvals</span>
          <strong>{pending.length}</strong>
        </div>
        <div className="stat">
          <span>Audit entries</span>
          <strong>{state.audit.length}</strong>
        </div>
      </div>

      <Card title="Smallest useful workflow" subtitle="Every step is local and every consequential action is gated.">
        <ol className="steps">
          <li>Paste a message, URL, claim or private text in <strong>Verify</strong>.</li>
          <li>Run the local checks; evidence, uncertainty and limitations are shown separately.</li>
          <li>Read the result before acting. Nothing is sent anywhere.</li>
          <li>Quarantine bookkeeping, exports and deletions go through <strong>Approvals</strong> when policy requires it.</li>
          <li>Review the append-only <strong>Audit trail</strong> or export a report.</li>
        </ol>
        <div className="row gap wrap">
          <button className="primary" type="button" onClick={() => onNavigate('verify')}>
            Run a verification
          </button>
          <button type="button" onClick={() => onNavigate('quarantine')}>
            Open quarantine
          </button>
          <button type="button" onClick={() => onNavigate('approvals')}>
            Review approvals
          </button>
        </div>
      </Card>

      <Card title="Recent analyses" subtitle="Raw pasted text is never stored; previews are masked.">
        {recent.length === 0 ? (
          <p className="muted">No analyses yet. Run your first verification.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>When</th>
                <th>Kind</th>
                <th>Title</th>
                <th>Outcome</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {recent.map((analysis) => (
                <tr key={analysis.id}>
                  <td className="nowrap">{formatTime(analysis.createdAt)}</td>
                  <td>
                    <Badge>{analysis.kind}</Badge>
                  </td>
                  <td>{analysis.title}</td>
                  <td>
                    <OutcomeBadge outcome={analysis.outcome} />
                  </td>
                  <td>
                    <button type="button" onClick={() => onOpen(analysis.id)}>
                      View
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Card title="Visible limits" subtitle="These are deliberate, not placeholders.">
        <ul className="limits">
          <li>The verifier is heuristic. A clean result is not a safety guarantee.</li>
          <li>Quarantine records are bookkeeping only: this app never moves or deletes files.</li>
          <li>Media authenticity inspection is unsupported and says so.</li>
          <li>No reputation service, AI provider or cloud sync is contacted.</li>
        </ul>
      </Card>
    </div>
  )
}

function VerifyView({
  state,
  actorId,
  notify,
  selectedAnalysisId,
  onSelect,
}: {
  state: AppData
  actorId: string
  notify: Notify
  selectedAnalysisId: string | null
  onSelect: (id: string | null) => void
}) {
  const [kind, setKind] = useState<AnalysisKind>('message')
  const [text, setText] = useState('')
  const [url, setUrl] = useState('https://')
  const [allowFetch, setAllowFetch] = useState(false)
  const [mediaName, setMediaName] = useState('')
  const [mediaType, setMediaType] = useState('image/png')
  const [busy, setBusy] = useState(false)
  const selected = state.analyses.find((entry) => entry.id === selectedAnalysisId)

  const submit = async () => {
    setBusy(true)
    try {
      const input: AnalysisInput =
        kind === 'url'
          ? { kind: 'url', url, allowFetch }
          : kind === 'media'
            ? { kind: 'media', fileName: mediaName, mimeType: mediaType }
            : kind === 'privacy'
              ? { kind: 'privacy', text }
              : kind === 'claim'
                ? { kind: 'claim', text }
                : { kind: 'message', text }
      const record = await service.runAnalysis(input, actorId)
      onSelect(record.id)
      notify('info', `Verification recorded: ${record.outcome}`)
      if (kind !== 'url' && kind !== 'media') setText('')
    } catch (error) {
      notify('error', message(error))
    } finally {
      setBusy(false)
    }
  }

  const canSubmit =
    kind === 'url' ? url.trim().length > 0 : kind === 'media' ? mediaName.trim().length > 0 : text.trim().length > 0

  if (selected) {
    return (
      <ResultView
        record={selected}
        state={state}
        actorId={actorId}
        notify={notify}
        onBack={() => onSelect(null)}
        onDeleted={() => onSelect(null)}
      />
    )
  }

  return (
    <div className="stack">
      <Card
        title="Run a local verification"
        subtitle="Choose an item type. Raw text is masked and discarded; only the masked preview and findings are stored."
      >
        <div className="segmented" role="group" aria-label="Item type">
          {KINDS.map((item) => (
            <button
              key={item}
              type="button"
              className={kind === item ? 'segment active' : 'segment'}
              aria-pressed={kind === item}
              onClick={() => setKind(item)}
            >
              {item}
            </button>
          ))}
        </div>

        {kind === 'url' ? (
          <div className="form-grid">
            <label className="wide">
              URL
              <input value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://example.com/page" />
            </label>
            <label className="checkbox wide">
              <input type="checkbox" checked={allowFetch} onChange={(event) => setAllowFetch(event.target.checked)} />
              Fetch this page once for inspection (per-submission opt-in)
            </label>
            {state.settings.networkMode !== 'opt-in' && (
              <p className="notice-line wide">
                Network mode is local-only, so fetching is blocked. Change it in Settings if you want guarded fetches.
              </p>
            )}
            {!isDesktopAvailable() && (
              <p className="notice-line wide">
                Fetching runs only in the desktop app, where the SSRF guard lives in the Electron main process. In the
                browser the URL is still checked for address shape.
              </p>
            )}
            <p className="muted small wide">
              The fetch is limited in size and time, http/https only, and private/loopback/link-local addresses are
              blocked before every request and redirect.
            </p>
          </div>
        ) : kind === 'media' ? (
          <div className="form-grid">
            <label>
              File name
              <input value={mediaName} onChange={(event) => setMediaName(event.target.value)} placeholder="photo.png" />
            </label>
            <label>
              MIME type
              <input value={mediaType} onChange={(event) => setMediaType(event.target.value)} />
            </label>
            <p className="notice-line wide">
              Media authenticity detection is not implemented. The result will say “unsupported” rather than guess.
            </p>
          </div>
        ) : (
          <div className="form-grid">
            <label className="wide">
              {kind === 'message' ? 'Message text' : kind === 'claim' ? 'Claim text' : 'Text to scan for private data'}
              <textarea
                rows={6}
                value={text}
                onChange={(event) => setText(event.target.value)}
                placeholder={
                  kind === 'privacy'
                    ? 'Paste text that may contain emails, phone numbers, card numbers or credentials'
                    : 'Paste the content you want to check'
                }
              />
            </label>
          </div>
        )}

        <div className="row gap">
          <button className="primary" type="button" disabled={busy || !canSubmit} onClick={() => void submit()}>
            {busy ? 'Running local checks…' : 'Run local verification'}
          </button>
          <Badge>{kind}</Badge>
        </div>
      </Card>

      <Card title="Past analyses" subtitle="Click one to reopen its evidence and limitations.">
        {state.analyses.length === 0 ? (
          <p className="muted">Nothing recorded yet.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>When</th>
                <th>Kind</th>
                <th>Title</th>
                <th>Outcome</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {state.analyses
                .slice()
                .sort((a, b) => b.createdAt - a.createdAt)
                .map((analysis) => (
                  <tr key={analysis.id}>
                    <td className="nowrap">{formatTime(analysis.createdAt)}</td>
                    <td>
                      <Badge>{analysis.kind}</Badge>
                    </td>
                    <td>{analysis.title}</td>
                    <td>
                      <OutcomeBadge outcome={analysis.outcome} />
                    </td>
                    <td>
                      <button type="button" onClick={() => onSelect(analysis.id)}>
                        Open
                      </button>
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  )
}

function ResultView({
  record,
  state,
  actorId,
  notify,
  onBack,
  onDeleted,
}: {
  record: AnalysisRecord
  state: AppData
  actorId: string
  notify: Notify
  onBack: () => void
  onDeleted: () => void
}) {
  const [busy, setBusy] = useState<ExportFormat | null>(null)

  const exportNow = async (format: ExportFormat) => {
    setBusy(format)
    try {
      const outcome = service.requestReportExport(record.id, format, actorId)
      if (outcome.artifact) notify('info', await saveArtifact(outcome.artifact))
      else notify('info', outcome.detail)
    } catch (error) {
      notify('error', message(error))
    } finally {
      setBusy(null)
    }
  }

  const deleteNow = () => {
    try {
      const outcome = service.requestEvidenceDeletion(record.id, actorId)
      notify('info', outcome.detail)
      if (outcome.executed) onDeleted()
    } catch (error) {
      notify('error', message(error))
    }
  }

  return (
    <div className="stack">
      <div className="row gap wrap">
        <button type="button" onClick={onBack}>
          ← Back
        </button>
        <OutcomeBadge outcome={record.outcome} />
        <Badge>{record.kind}</Badge>
        <Badge>{record.provider}</Badge>
        {record.networkUsed && <Badge tone="warn">network used (opted in)</Badge>}
      </div>

      <Card title={record.title} subtitle={`${formatTime(record.createdAt)} · ${record.id}`}>
        <p className="summary">{record.summary}</p>
        <ConfidenceBar value={record.confidence} />
        <div className="preview">
          <span className="muted small">Stored input preview (masked)</span>
          <code>{record.inputPreview || '(empty)'}</code>
        </div>
        <div className="row gap wrap">
          <button className="primary" type="button" disabled={busy !== null} onClick={() => void exportNow('json')}>
            {busy === 'json' ? 'Preparing JSON report…' : 'Export JSON report'}
          </button>
          <button type="button" disabled={busy !== null} onClick={() => void exportNow('markdown')}>
            {busy === 'markdown' ? 'Preparing Markdown report…' : 'Export Markdown report'}
          </button>
          <button className="danger" type="button" disabled={busy !== null} onClick={deleteNow}>
            Delete this record
          </button>
        </div>
        <p className="muted small">
          Export and deletion follow the approval policy. If a request is created, finish it in Approvals.
        </p>
      </Card>

      <Card title="Evidence" subtitle="Each observation is listed with its own result.">
        {record.evidence.length === 0 ? (
          <p className="muted">No evidence items were recorded.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Result</th>
                <th>Check</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {record.evidence.map((item) => (
                <tr key={item.id}>
                  <td>
                    <Badge tone={item.result === 'pass' ? 'good' : item.result === 'fail' ? 'bad' : 'warn'}>
                      {item.result}
                    </Badge>
                  </td>
                  <td>{item.title}</td>
                  <td>{item.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Card title="Privacy findings" subtitle="Only masked values are ever stored.">
        {record.findings.length === 0 ? (
          <p className="muted">No privacy pattern matched in this input.</p>
        ) : (
          <div className="finding-list">
            {record.findings.map((finding) => (
              <div className="finding" key={finding.id}>
                <div className="row gap">
                  <Badge tone={finding.severity === 'high' ? 'bad' : finding.severity === 'medium' ? 'warn' : 'neutral'}>
                    {finding.severity}
                  </Badge>
                  <strong>{finding.label}</strong>
                  <code>{finding.masked}</code>
                </div>
                <p className="muted small">{finding.detail}</p>
              </div>
            ))}
          </div>
        )}
      </Card>

      <div className="two-col">
        <Card title="Recommendations">
          {record.recommendations.length === 0 ? (
            <p className="muted">No recommendations were recorded.</p>
          ) : (
            <ul className="limits">
              {record.recommendations.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="Limitations">
          {record.limitations.length === 0 ? (
            <p className="muted">No limitations were recorded.</p>
          ) : (
            <ul className="limits">
              {record.limitations.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Record context">
        <dl className="facts">
          <dt>Workspace</dt>
          <dd>{state.workspace?.name}</dd>
          <dt>Created by</dt>
          <dd>{state.actors.find((actor) => actor.id === record.createdBy)?.name ?? record.createdBy}</dd>
          <dt>Provider</dt>
          <dd>{record.provider}</dd>
          <dt>Network used</dt>
          <dd>{record.networkUsed ? 'Yes, explicit per-submission opt-in' : 'No'}</dd>
        </dl>
      </Card>
    </div>
  )
}

function QuarantineView({ state, actorId, notify }: { state: AppData; actorId: string; notify: Notify }) {
  const [label, setLabel] = useState('')
  const [originalPath, setOriginalPath] = useState('')
  const [reason, setReason] = useState('')
  const [note, setNote] = useState('')
  const [failureDrafts, setFailureDrafts] = useState<Record<string, string>>({})

  const create = () => {
    try {
      const record = service.createQuarantine(label, originalPath, reason, note, actorId)
      notify('info', `Quarantine record ${record.status}: ${record.label}`)
      setLabel('')
      setOriginalPath('')
      setReason('')
      setNote('')
    } catch (error) {
      notify('error', message(error))
    }
  }

  const request = (fn: () => { executed: boolean; detail: string }) => {
    try {
      notify('info', fn().detail)
    } catch (error) {
      notify('error', message(error))
    }
  }

  const markFailed = (record: QuarantineRecord) => {
    const draft = failureDrafts[record.id] ?? ''
    if (draft.trim().length === 0) {
      notify('error', 'Type a failure reason first')
      return
    }
    try {
      service.markQuarantineFailed(record.id, draft, actorId)
      notify('info', 'Quarantine record marked failed')
      setFailureDrafts((current) => ({ ...current, [record.id]: '' }))
    } catch (error) {
      notify('error', message(error))
    }
  }

  return (
    <div className="stack">
      <div className="callout">
        <strong>Bookkeeping only.</strong> This workbench never moves, renames or deletes files. A record documents what a
        human did or should do, and the audit trail keeps it honest.
      </div>

      <Card title="Create a quarantine record" subtitle="Repeating the same label and path returns the existing open record.">
        <div className="form-grid">
          <label>
            Label
            <input value={label} onChange={(event) => setLabel(event.target.value)} placeholder="Suspicious invoice.pdf" />
          </label>
          <label>
            Original path
            <input
              value={originalPath}
              onChange={(event) => setOriginalPath(event.target.value)}
              placeholder="C:\\Users\\me\\Downloads\\invoice.pdf"
            />
          </label>
          <label className="wide">
            Reason
            <input value={reason} onChange={(event) => setReason(event.target.value)} placeholder="Unknown sender attachment" />
          </label>
          <label className="wide">
            Note (optional)
            <input value={note} onChange={(event) => setNote(event.target.value)} placeholder="Where it came from, what you observed" />
          </label>
        </div>
        <button
          className="primary"
          type="button"
          disabled={label.trim().length === 0 || originalPath.trim().length === 0}
          onClick={create}
        >
          Create bookkeeping record
        </button>
      </Card>

      <Card title="Quarantine records" subtitle="Activation and restore follow the approval policy.">
        {state.quarantines.length === 0 ? (
          <p className="muted">No quarantine records yet.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Item</th>
                <th>Path</th>
                <th>Status</th>
                <th>Reason</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {state.quarantines
                .slice()
                .sort((a, b) => b.createdAt - a.createdAt)
                .map((record) => (
                  <tr key={record.id}>
                    <td>
                      <strong>{record.label}</strong>
                      <div className="muted small">{formatTime(record.createdAt)}</div>
                    </td>
                    <td>
                      <code className="path">{record.originalPath}</code>
                      {record.note && <div className="muted small">{record.note}</div>}
                    </td>
                    <td>
                      <QuarantineBadge status={record.status} />
                      {record.failureReason && <div className="muted small">{record.failureReason}</div>}
                    </td>
                    <td>{record.reason}</td>
                    <td>
                      <div className="row gap wrap">
                        {record.status === 'pending' && (
                          <button
                            type="button"
                            onClick={() => request(() => service.requestQuarantineActivation(record.id, actorId))}
                          >
                            Activate
                          </button>
                        )}
                        {record.status === 'active' && (
                          <button
                            type="button"
                            onClick={() => request(() => service.requestQuarantineRestore(record.id, actorId))}
                          >
                            Restore
                          </button>
                        )}
                        {(record.status === 'pending' || record.status === 'active') && (
                          <details className="inline-details">
                            <summary>Mark failed</summary>
                            <div className="row gap">
                              <input
                                value={failureDrafts[record.id] ?? ''}
                                onChange={(event) =>
                                  setFailureDrafts((current) => ({ ...current, [record.id]: event.target.value }))
                                }
                                placeholder="Failure reason"
                              />
                              <button type="button" onClick={() => markFailed(record)}>
                                Confirm
                              </button>
                            </div>
                          </details>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  )
}

function ApprovalsView({ state, actorId, notify }: { state: AppData; actorId: string; notify: Notify }) {
  const pending = service.pendingApprovals()
  const history = state.approvals.slice().sort((a, b) => b.createdAt - a.createdAt)
  const actor = state.actors.find((candidate) => candidate.id === actorId)
  const canApproveNow = actor?.role === 'admin'

  const execute = async (request: ApprovalRequest) => {
    try {
      const result = service.executeApproval(request.id, actorId)
      if (result.artifact) notify('info', await saveArtifact(result.artifact))
      else notify(result.ok ? 'info' : 'error', result.detail)
    } catch (error) {
      notify('error', message(error))
    }
  }

  return (
    <div className="stack">
      <Card
        title="Pending approvals"
        subtitle="You cannot approve your own request. Dual control needs two distinct approvers."
      >
        {!canApproveNow && (
          <p className="notice-line">You are acting as {actor?.role ?? 'an unknown role'}; only admins can approve or execute.</p>
        )}
        {pending.length === 0 ? (
          <p className="muted">No pending approvals. Requests appear here after a gated action.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Action</th>
                <th>Target</th>
                <th>Requested by</th>
                <th>Tier</th>
                <th>State</th>
                <th>Decision</th>
              </tr>
            </thead>
            <tbody>
              {pending.map((request) => {
                const satisfied = isSatisfied(request, state.settings.policy)
                const frozenTier = tierForRequest(request, state.settings.policy)
                const selfRequest = request.requestedBy === actorId
                return (
                  <tr key={request.id}>
                    <td>
                      <code>{request.action}</code>
                    </td>
                    <td>
                      {targetLabel(state, request)}
                      <div className="muted small">{request.targetId}</div>
                    </td>
                    <td>{state.actors.find((entry) => entry.id === request.requestedBy)?.name ?? request.requestedBy}</td>
                    <td>
                      <Badge>{frozenTier} (frozen)</Badge>
                    </td>
                    <td>
                      <ApprovalBadge request={request} state={state} />
                    </td>
                    <td>
                      <div className="row gap wrap">
                        <button
                          type="button"
                          disabled={!canApproveNow || request.status !== 'pending' || selfRequest}
                          onClick={() => {
                            try {
                              const result = service.approve(request.id, actorId)
                              notify('info', result.satisfied ? 'Approval satisfied — execute it now' : 'Approval recorded; more are needed')
                            } catch (error) {
                              notify('error', message(error))
                            }
                          }}
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={!canApproveNow || request.status !== 'pending' || selfRequest}
                          onClick={() => {
                            try {
                              service.reject(request.id, actorId)
                              notify('info', 'Request rejected')
                            } catch (error) {
                              notify('error', message(error))
                            }
                          }}
                        >
                          Reject
                        </button>
                        <button
                          className="primary"
                          type="button"
                          disabled={!canApproveNow || !satisfied || request.status === 'executed' || request.status === 'rejected'}
                          onClick={() => void execute(request)}
                        >
                          Execute
                        </button>
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </Card>

      <Card title="All approval requests" subtitle="Frozen payloads are kept with each request for auditability.">
        {history.length === 0 ? (
          <p className="muted">No approval requests yet.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>When</th>
                <th>Action</th>
                <th>Target</th>
                <th>Tier</th>
                <th>Status</th>
                <th>Approvers</th>
                <th>Payload</th>
              </tr>
            </thead>
            <tbody>
              {history.map((request) => (
                <tr key={request.id}>
                  <td className="nowrap">{formatTime(request.createdAt)}</td>
                  <td>
                    <code>{request.action}</code>
                  </td>
                  <td>{targetLabel(state, request)}</td>
                  <td>{tierForRequest(request, state.settings.policy)}</td>
                  <td>
                    <Badge tone={request.status === 'rejected' ? 'bad' : request.status === 'executed' ? 'good' : 'neutral'}>
                      {request.status}
                    </Badge>
                  </td>
                  <td>
                    {request.approvals.length > 0
                      ? request.approvals
                          .map((id) => state.actors.find((entry) => entry.id === id)?.name ?? id)
                          .join(', ')
                      : 'none'}
                  </td>
                  <td>
                    {request.payload ? (
                      <details>
                        <summary>View</summary>
                        <pre className="json">{JSON.stringify(request.payload, null, 2)}</pre>
                      </details>
                    ) : (
                      <span className="muted">none</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  )
}

function AuditView({ state }: { state: AppData }) {
  const [targetType, setTargetType] = useState('')
  const entries = state.audit
    .filter((entry) => (targetType ? entry.targetType === targetType : true))
    .slice()
    .sort((a, b) => b.seq - a.seq)
  const types = [...new Set(state.audit.map((entry) => entry.targetType))].sort()

  return (
    <Card
      title="Audit trail"
      subtitle="Append-only: every change records actor, time, source and before/after snapshots."
    >
      <div className="row gap wrap">
        <label>
          Filter by record type
          <select value={targetType} onChange={(event: ChangeEvent<HTMLSelectElement>) => setTargetType(event.target.value)}>
            <option value="">All record types</option>
            {types.map((type) => (
              <option key={type} value={type}>
                {type}
              </option>
            ))}
          </select>
        </label>
        <Badge>{entries.length} entries</Badge>
      </div>
      {entries.length === 0 ? (
        <p className="muted">Nothing recorded yet.</p>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>#</th>
              <th>When</th>
              <th>Action</th>
              <th>Actor</th>
              <th>Source</th>
              <th>Detail</th>
              <th>Snapshot</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((entry) => (
              <tr key={entry.seq}>
                <td className="num">{entry.seq}</td>
                <td className="nowrap">{formatTime(entry.at)}</td>
                <td>
                  <code>{entry.action}</code>
                </td>
                <td>{state.actors.find((actor) => actor.id === entry.actorId)?.name ?? entry.actorId}</td>
                <td>
                  <Badge tone={entry.source === 'analysis' ? 'warn' : 'neutral'}>{entry.source}</Badge>
                </td>
                <td>{entry.detail}</td>
                <td>
                  {entry.before !== undefined || entry.after !== undefined ? (
                    <details>
                      <summary>View</summary>
                      <div className="snapshot">
                        <span className="muted small">before</span>
                        <pre className="json">{JSON.stringify(entry.before ?? null, null, 2)}</pre>
                        <span className="muted small">after</span>
                        <pre className="json">{JSON.stringify(entry.after ?? null, null, 2)}</pre>
                      </div>
                    </details>
                  ) : (
                    <span className="muted">none</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  )
}

function SettingsView({ state, actorId, notify }: { state: AppData; actorId: string; notify: Notify }) {
  const [restoreText, setRestoreText] = useState('')
  const [plan, setPlan] = useState<RestorePlan | null>(null)
  const [newMember, setNewMember] = useState('')
  const [newRole, setNewRole] = useState<Role>('admin')
  const [exporting, setExporting] = useState(false)
  const [confirmClear, setConfirmClear] = useState(false)
  const actor = state.actors.find((candidate) => candidate.id === actorId)
  const isAdmin = actor?.role === 'admin'
  const summary = service.securitySummary()

  const exportBackup = async () => {
    setExporting(true)
    try {
      const artifact: Artifact = {
        filename: `digital-guardian-backup-${new Date().toISOString().slice(0, 10)}.json`,
        mime: 'application/json',
        content: service.exportBackup(),
      }
      notify('info', await saveArtifact(artifact))
    } catch (error) {
      notify('error', message(error))
    } finally {
      setExporting(false)
    }
  }

  const loadBackupFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    if (!file) return
    setRestoreText(await file.text())
    setPlan(null)
    event.target.value = ''
  }

  const applyRestore = () => {
    try {
      const result = service.restoreFromJson(restoreText, actorId, true)
      notify(result.ok ? 'info' : 'error', result.ok ? 'Verified backup restored' : result.errors.join('; '))
      if (result.ok) {
        setPlan(null)
        setRestoreText('')
      }
    } catch (error) {
      notify('error', message(error))
    }
  }

  return (
    <div className="stack">
      <Card title="Network posture" subtitle="Opt-in only enables the guarded URL fetch; no AI or reputation service is ever used.">
        <div className="row gap wrap">
          {(['local-only', 'opt-in'] as NetworkMode[]).map((mode) => (
            <button
              key={mode}
              className={state.settings.networkMode === mode ? 'primary' : ''}
              type="button"
              disabled={!isAdmin}
              onClick={() => {
                try {
                  service.setNetworkMode(mode, actorId)
                  notify('info', `Network mode set to ${mode}`)
                } catch (error) {
                  notify('error', message(error))
                }
              }}
            >
              {mode}
            </button>
          ))}
          <Badge tone={state.settings.networkMode === 'local-only' ? 'good' : 'warn'}>{state.settings.networkMode}</Badge>
        </div>
        <p className="muted small">
          Blocked fetch attempts: {summary.blockedAttempts} · Guarded fetcher:{' '}
          {summary.fetcherAvailable ? 'available in this environment' : 'not available here'} · Desktop bridge:{' '}
          {summary.isDesktop ? 'connected' : 'not connected'}
        </p>
      </Card>

      <Card
        title="Approval policy"
        subtitle="Admin-only changes. Every tier change is itself an approval-gated action."
      >
        {!isAdmin && <p className="notice-line">Only admins can propose policy changes.</p>}
        <table className="table">
          <thead>
            <tr>
              <th>Action</th>
              <th>Current tier</th>
              <th>Propose change</th>
            </tr>
          </thead>
          <tbody>
            {ACTIONS.map((action) => (
              <tr key={action}>
                <td>
                  <code>{action}</code>
                </td>
                <td>
                  <Badge tone="good">{state.settings.policy.tiers[action]}</Badge>
                </td>
                <td>
                  <select
                    value={state.settings.policy.tiers[action]}
                    disabled={!isAdmin}
                    onChange={(event) => {
                      try {
                        const outcome = service.requestPolicyChange(action, event.target.value as ApprovalTier, actorId)
                        notify('info', outcome.detail)
                      } catch (error) {
                        notify('error', message(error))
                      }
                    }}
                  >
                    {TIERS.map((tier) => (
                      <option key={tier} value={tier}>
                        {tier}
                      </option>
                    ))}
                  </select>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>

      <Card title="Team" subtitle="Admins approve; users can request quarantine and export actions.">
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Role</th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>
            {state.actors.map((entry) => (
              <tr key={entry.id}>
                <td>{entry.name}</td>
                <td>
                  <Badge tone={entry.role === 'admin' ? 'warn' : 'neutral'}>{entry.role}</Badge>
                </td>
                <td>{formatTime(entry.createdAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="row gap wrap">
          <input
            value={newMember}
            onChange={(event) => setNewMember(event.target.value)}
            placeholder="New member name"
            disabled={!isAdmin}
          />
          <select value={newRole} onChange={(event) => setNewRole(event.target.value as Role)} disabled={!isAdmin}>
            <option value="admin">admin</option>
            <option value="user">user</option>
          </select>
          <button
            type="button"
            disabled={!isAdmin || newMember.trim().length === 0}
            onClick={() => {
              try {
                service.addActor(newMember, newRole, actorId)
                notify('info', `${newRole} "${newMember}" added`)
                setNewMember('')
              } catch (error) {
                notify('error', message(error))
              }
            }}
          >
            Add member
          </button>
        </div>
      </Card>

      <Card title="Backup" subtitle="A checksummed document containing every data domain.">
        <button className="primary" type="button" disabled={exporting} onClick={() => void exportBackup()}>
          {exporting ? 'Preparing backup…' : 'Download backup JSON'}
        </button>
      </Card>

      <Card title="Restore" subtitle="Dry-run first: the plan shows per-domain counts before anything is replaced.">
        <div className="row gap wrap">
          <input type="file" accept="application/json" onChange={(event) => void loadBackupFile(event)} />
          <button
            type="button"
            disabled={!restoreText}
            onClick={() => {
              try {
                setPlan(service.restoreFromJson(restoreText, actorId, false))
              } catch (error) {
                notify('error', message(error))
              }
            }}
          >
            Dry-run restore
          </button>
          <button className="primary" type="button" disabled={!restoreText || !plan?.ok} onClick={applyRestore}>
            Apply verified restore
          </button>
        </div>
        <label className="wide">
          Backup JSON
          <textarea
            rows={5}
            value={restoreText}
            onChange={(event) => setRestoreText(event.target.value)}
            placeholder="Paste a backup document or choose a file"
          />
        </label>
        {plan && (
          <div className={plan.ok ? 'plan plan-ok' : 'plan plan-bad'}>
            <strong>{plan.ok ? 'Validated — safe to apply' : 'Restore blocked'}</strong>
            {plan.errors.length > 0 && (
              <ul>
                {plan.errors.map((error) => (
                  <li key={error}>{error}</li>
                ))}
              </ul>
            )}
            <table className="table compact">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Current</th>
                  <th>From backup</th>
                </tr>
              </thead>
              <tbody>
                {plan.summary.map((row) => (
                  <tr key={row.domain}>
                    <td>{row.domain}</td>
                    <td className="num">{row.before}</td>
                    <td className="num">{row.after}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="Danger zone" subtitle="Deleting local data cannot be undone unless you exported a backup.">
        {confirmClear ? (
          <div className="stack">
            <p className="muted">
              This removes every local record on this device. Export a backup first if you may need the data.
            </p>
            <div className="row gap wrap">
              <button
                className="danger"
                type="button"
                onClick={() => {
                  service.clearAll()
                  setConfirmClear(false)
                  notify('info', 'Local data cleared')
                }}
              >
                Yes, delete all local data
              </button>
              <button type="button" onClick={() => setConfirmClear(false)}>
                Cancel
              </button>
            </div>
          </div>
        ) : (
          <button className="danger" type="button" onClick={() => setConfirmClear(true)}>
            Clear all local data
          </button>
        )}
      </Card>

      <Card title="What this build does not do">
        <ul className="limits">
          <li>No antivirus driver, no SOC, no law-enforcement tooling, no guaranteed verdict.</li>
          <li>No file movement: quarantine records are bookkeeping that a human acts on.</li>
          <li>No media authenticity or deepfake detection; media checks report “unsupported”.</li>
          <li>No cloud sync, no AI provider, no reputation lookup. URL fetching is the only optional network use.</li>
        </ul>
      </Card>
    </div>
  )
}
