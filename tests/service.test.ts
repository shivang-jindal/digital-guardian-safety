import { describe, expect, it, vi } from 'vitest'

import { NotFoundError, PermissionError, ValidationError } from '../src/core/errors'
import { MemoryPersistence } from '../src/core/persistence'
import { SafetyService } from '../src/core/service'
import { SafetyStore } from '../src/core/store'
import type { UrlFetcher } from '../src/core/verifier'

function makeService(options: { fetcher?: UrlFetcher } = {}) {
  let time = 1_000
  const store = new SafetyStore({ persistence: new MemoryPersistence(), clock: () => time })
  const service = new SafetyService({ store, clock: () => time, urlFetcher: options.fetcher })
  const setup = service.bootstrap({ workspace: 'Test workspace', owner: 'Owner', reviewer: 'Reviewer' })
  return { service, store, setup, advance: (ms = 1) => (time += ms) }
}

describe('analysis pipeline', () => {
  it('records a message analysis without persisting raw secrets', async () => {
    const { service, store, setup } = makeService()
    const rawEmail = 'alice@example.com'
    const rawCard = '4111 1111 1111 1111'
    const record = await service.runAnalysis(
      { kind: 'message', text: `URGENT: confirm your password. Email ${rawEmail} or card ${rawCard}.` },
      setup.ownerId,
    )
    expect(store.getState().analyses).toHaveLength(1)
    expect(record.kind).toBe('message')
    expect(record.outcome).toBe('fail')
    expect(record.findings.length).toBeGreaterThan(0)
    expect(record.networkUsed).toBe(false)
    const stored = JSON.stringify(store.getState())
    expect(stored).not.toContain(rawEmail)
    expect(stored).not.toContain(rawCard)
  })

  it('records a privacy scan', async () => {
    const { service, setup } = makeService()
    const record = await service.runAnalysis(
      { kind: 'privacy', text: 'Reach bob@example.org or 123-45-6789' },
      setup.ownerId,
    )
    expect(record.kind).toBe('privacy')
    expect(record.findings.length).toBeGreaterThan(0)
    expect(record.inputPreview).not.toContain('bob@example.org')
  })

  it('reports media inspection as unsupported instead of guessing', async () => {
    const { service, setup } = makeService()
    const record = await service.runAnalysis(
      { kind: 'media', fileName: 'photo.png', mimeType: 'image/png' },
      setup.ownerId,
    )
    expect(record.outcome).toBe('unsupported')
    expect(record.confidence).toBe(0)
  })

  it('refuses an unknown actor', async () => {
    const { service } = makeService()
    await expect(service.runAnalysis({ kind: 'privacy', text: 'x' }, 'actor_missing')).rejects.toThrow(NotFoundError)
  })
})

describe('URL fetch opt-in', () => {
  const page = {
    ok: true,
    status: 200,
    finalUrl: 'https://example.com/',
    contentType: 'text/html',
    text: `<html><title>Example</title><body>${'Readable content. '.repeat(20)}</body></html>`,
  }

  it('fetches only when network mode and per-submission opt-in agree', async () => {
    const fetcher = vi.fn(async () => page)
    const { service, setup } = makeService({ fetcher })
    service.setNetworkMode('opt-in', setup.ownerId)
    const record = await service.runAnalysis(
      { kind: 'url', url: 'https://example.com/', allowFetch: true },
      setup.ownerId,
    )
    expect(fetcher).toHaveBeenCalledTimes(1)
    expect(record.networkUsed).toBe(true)
    expect(record.provider).toBe('local-verifier+ssrf-fetch')
  })

  it('blocks the fetch in local-only mode and records the attempt', async () => {
    const fetcher = vi.fn(async () => page)
    const { service, store, setup } = makeService({ fetcher })
    const record = await service.runAnalysis(
      { kind: 'url', url: 'https://example.com/', allowFetch: true },
      setup.ownerId,
    )
    expect(fetcher).not.toHaveBeenCalled()
    expect(record.networkUsed).toBe(false)
    expect(store.getState().session.blockedAttempts).toBe(1)
  })

  it('stays inconclusive when no desktop fetcher exists', async () => {
    const { service, setup } = makeService()
    service.setNetworkMode('opt-in', setup.ownerId)
    const record = await service.runAnalysis(
      { kind: 'url', url: 'https://example.com/', allowFetch: true },
      setup.ownerId,
    )
    expect(record.outcome).toBe('inconclusive')
    expect(record.networkUsed).toBe(false)
  })
})

describe('quarantine lifecycle through approvals', () => {
  it('activates and restores only after a satisfied approval', async () => {
    const { service, store, setup } = makeService()
    const record = service.createQuarantine('Invoice', 'C:/tmp/invoice.pdf', 'unknown sender', 'note', setup.ownerId)
    expect(record.status).toBe('pending')

    const activation = service.requestQuarantineActivation(record.id, setup.ownerId)
    expect(activation.executed).toBe(false)
    expect(activation.request?.payload?.policyTier).toBe('review')
    service.approve(activation.request!.id, setup.reviewerId)
    const result = service.executeApproval(activation.request!.id, setup.reviewerId)
    expect(result.ok).toBe(true)
    expect(store.getState().quarantines[0].status).toBe('active')

    const restore = service.requestQuarantineRestore(record.id, setup.ownerId)
    service.approve(restore.request!.id, setup.reviewerId)
    service.executeApproval(restore.request!.id, setup.reviewerId)
    expect(store.getState().quarantines[0].status).toBe('restored')
  })
})

describe('gated actions', () => {
  it('exports a masked report immediately under the auto tier', async () => {
    const { service, setup } = makeService()
    const record = await service.runAnalysis({ kind: 'privacy', text: 'Reach bob@example.org' }, setup.ownerId)

    const markdown = service.requestReportExport(record.id, 'markdown', setup.ownerId)
    expect(markdown.executed).toBe(true)
    expect(markdown.artifact?.filename).toMatch(/\.md$/)
    expect(markdown.artifact?.content).toContain('# Digital Guardian Safety report')
    expect(markdown.artifact?.content).not.toContain('bob@example.org')

    const json = service.requestReportExport(record.id, 'json', setup.ownerId)
    const document = JSON.parse(json.artifact!.content)
    expect(document.format).toBe('digital-guardian.report')
    expect(document.analysis.id).toBe(record.id)
  })

  it('requires two distinct approvers before deleting evidence', async () => {
    const { service, store, setup } = makeService()
    const record = await service.runAnalysis({ kind: 'privacy', text: 'hello' }, setup.ownerId)
    const third = service.addActor('Third admin', 'admin', setup.ownerId)

    const outcome = service.requestEvidenceDeletion(record.id, setup.ownerId)
    expect(outcome.request?.payload?.policyTier).toBe('dual')
    service.approve(outcome.request!.id, setup.reviewerId)
    expect(() => service.executeApproval(outcome.request!.id, setup.reviewerId)).toThrow(ValidationError)
    service.approve(outcome.request!.id, third.id)
    service.executeApproval(outcome.request!.id, third.id)
    expect(store.getState().analyses.find((entry) => entry.id === record.id)).toBeUndefined()
  })

  it('applies an auto-tier action directly', () => {
    const { service, store, setup } = makeService()
    store.setPolicyTier(setup.workspaceId, 'quarantine', 'auto', setup.ownerId)
    const record = service.createQuarantine('Invoice', 'C:/tmp/invoice.pdf', 'unknown', '', setup.ownerId)
    const outcome = service.requestQuarantineActivation(record.id, setup.ownerId)
    expect(outcome.executed).toBe(true)
    expect(store.getState().quarantines[0].status).toBe('active')
  })

  it('refuses settings changes from a non-admin', () => {
    const { service, setup } = makeService()
    const user = service.addActor('Standard user', 'user', setup.ownerId)
    expect(() => service.setNetworkMode('opt-in', user.id)).toThrow(PermissionError)
  })
})

describe('backup and restore through the service', () => {
  it('restores a verified backup', async () => {
    const { service, store, setup } = makeService()
    await service.runAnalysis({ kind: 'privacy', text: 'Reach bob@example.org' }, setup.ownerId)
    const backup = service.exportBackup()
    await service.runAnalysis({ kind: 'privacy', text: 'second record' }, setup.ownerId)
    expect(store.getState().analyses).toHaveLength(2)

    const plan = service.restoreFromJson(backup, setup.ownerId, false)
    expect(plan.ok).toBe(true)
    expect(plan.summary.find((row) => row.domain === 'analyses')?.after).toBe(1)

    service.restoreFromJson(backup, setup.ownerId, true)
    expect(store.getState().analyses).toHaveLength(1)
  })
})
