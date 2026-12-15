import { describe, expect, it } from 'vitest'

import { approvalsNeeded, isSatisfied, tierFor, tierForRequest } from '../src/core/approval'
import { PermissionError, ValidationError } from '../src/core/errors'
import { MemoryPersistence } from '../src/core/persistence'
import { SafetyService } from '../src/core/service'
import { SafetyStore } from '../src/core/store'

function makeService() {
  let time = 1_000
  const store = new SafetyStore({ persistence: new MemoryPersistence(), clock: () => time })
  const service = new SafetyService({ store, clock: () => time })
  const setup = service.bootstrap({ workspace: 'Test workspace', owner: 'Owner', reviewer: 'Reviewer' })
  return { service, store, setup, advance: (ms = 1) => (time += ms) }
}

describe('approval policy primitives', () => {
  it('maps tiers to the number of approvers', () => {
    expect(approvalsNeeded('auto')).toBe(0)
    expect(approvalsNeeded('review')).toBe(1)
    expect(approvalsNeeded('dual')).toBe(2)
  })

  it('reads the configured tier per action', () => {
    const { store } = makeService()
    const policy = store.getState().settings.policy
    expect(tierFor(policy, 'quarantine')).toBe('review')
    expect(tierFor(policy, 'export-report')).toBe('auto')
    expect(tierFor(policy, 'delete-evidence')).toBe('dual')
  })
})

describe('approval requests', () => {
  it('freezes the policy tier at request time', () => {
    const { service, store, setup } = makeService()
    const { request } = service.requestApproval('quarantine', 'quarantine_1', setup.ownerId)
    expect(request).not.toBeNull()
    expect(request?.payload?.policyTier).toBe('review')
    expect(isSatisfied(request!, store.getState().settings.policy)).toBe(false)

    // A later downgrade must not retroactively weaken the frozen control.
    store.setPolicyTier(setup.workspaceId, 'quarantine', 'auto', setup.ownerId)
    expect(tierFor(store.getState().settings.policy, 'quarantine')).toBe('auto')
    expect(tierForRequest(request!, store.getState().settings.policy)).toBe('review')
    expect(isSatisfied(request!, store.getState().settings.policy)).toBe(false)
  })

  it('does not create duplicate pending requests for the same target', () => {
    const { service, setup } = makeService()
    const first = service.requestApproval('quarantine', 'quarantine_1', setup.ownerId)
    const second = service.requestApproval('quarantine', 'quarantine_1', setup.ownerId)
    expect(first.request?.id).toBe(second.request?.id)
  })

  it('refuses self-approval', () => {
    const { service, setup } = makeService()
    const { request } = service.requestApproval('quarantine', 'quarantine_1', setup.ownerId)
    expect(() => service.approve(request!.id, setup.ownerId)).toThrow(PermissionError)
  })

  it('refuses approval from a non-admin actor', () => {
    const { service, setup } = makeService()
    const user = service.addActor('Standard user', 'user', setup.ownerId)
    const { request } = service.requestApproval('quarantine', 'quarantine_1', setup.ownerId)
    expect(() => service.approve(request!.id, user.id)).toThrow(PermissionError)
  })

  it('requires two distinct approvers for a dual-tier request', () => {
    const { service, store, setup } = makeService()
    const third = service.addActor('Third admin', 'admin', setup.ownerId)
    const { request } = service.requestApproval('delete-evidence', 'analysis_x', setup.ownerId)
    expect(request?.payload?.policyTier).toBe('dual')

    const first = service.approve(request!.id, setup.reviewerId)
    expect(first.satisfied).toBe(false)
    expect(isSatisfied(first.request, store.getState().settings.policy)).toBe(false)

    const second = service.approve(request!.id, third.id)
    expect(second.satisfied).toBe(true)
  })

  it('refuses a duplicate approval from the same admin', () => {
    const { service, setup } = makeService()
    service.addActor('Third admin', 'admin', setup.ownerId)
    const { request } = service.requestApproval('delete-evidence', 'analysis_x', setup.ownerId)
    service.approve(request!.id, setup.reviewerId)
    expect(() => service.approve(request!.id, setup.reviewerId)).toThrow(ValidationError)
  })

  it('returns auto-tier actions without a request', () => {
    const { service, setup } = makeService()
    const { request, tier } = service.requestApproval('export-report', 'analysis_x', setup.ownerId)
    expect(tier).toBe('auto')
    expect(request).toBeNull()
  })

  it('refuses to execute an unsatisfied approval', () => {
    const { service, setup } = makeService()
    const { request } = service.requestApproval('delete-evidence', 'analysis_x', setup.ownerId)
    service.approve(request!.id, setup.reviewerId)
    expect(() => service.executeApproval(request!.id, setup.reviewerId)).toThrow(ValidationError)
  })

  it('refuses to execute a rejected approval', () => {
    const { service, setup } = makeService()
    const { request } = service.requestApproval('quarantine', 'quarantine_1', setup.ownerId)
    service.reject(request!.id, setup.reviewerId)
    expect(() => service.executeApproval(request!.id, setup.reviewerId)).toThrow(ValidationError)
  })
})

describe('policy changes', () => {
  it('applies a policy change only after approval and execution', () => {
    const { service, store, setup } = makeService()
    const outcome = service.requestPolicyChange('quarantine', 'dual', setup.ownerId)
    expect(outcome.executed).toBe(false)
    expect(outcome.request).toBeDefined()
    expect(store.getState().settings.policy.tiers.quarantine).toBe('review')

    service.approve(outcome.request!.id, setup.reviewerId)
    service.executeApproval(outcome.request!.id, setup.reviewerId)
    expect(store.getState().settings.policy.tiers.quarantine).toBe('dual')
  })

  it('refuses a no-op policy change', () => {
    const { service, setup } = makeService()
    expect(() => service.requestPolicyChange('quarantine', 'review', setup.ownerId)).toThrow(ValidationError)
  })
})
