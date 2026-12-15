/**
 * Least-privilege approval policy.
 *
 * A request is created by a permitted actor; an approver must be an admin and
 * must not be the requester. "dual" requires two distinct approvers. The tier
 * captured on the request is authoritative, so a later policy edit cannot
 * retroactively weaken the control an action was approved under.
 */

import type { Actor, ApprovalPolicy, ApprovalRequest, ApprovalTier, ConsequenceAction, Role } from './types'

export const APPROVER_ROLES: Role[] = ['admin']

export const REQUEST_PERMISSIONS: Record<Role, ConsequenceAction[]> = {
  user: ['quarantine', 'restore-quarantine', 'export-report'],
  admin: ['quarantine', 'restore-quarantine', 'delete-evidence', 'export-report', 'change-policy'],
}

export function canRequest(role: Role, action: ConsequenceAction): boolean {
  return REQUEST_PERMISSIONS[role].includes(action)
}

export function canApprove(actor: Actor): boolean {
  return APPROVER_ROLES.includes(actor.role)
}

export function tierFor(policy: ApprovalPolicy, action: ConsequenceAction): ApprovalTier {
  return policy.tiers[action] ?? 'review'
}

export function approvalsNeeded(tier: ApprovalTier): number {
  return tier === 'dual' ? 2 : tier === 'review' ? 1 : 0
}

/** The tier captured when the request was made. */
export function tierForRequest(request: ApprovalRequest, policy: ApprovalPolicy): ApprovalTier {
  const captured = request.payload?.policyTier
  if (captured === 'auto' || captured === 'review' || captured === 'dual') return captured
  return tierFor(policy, request.action)
}

export function isSatisfied(request: ApprovalRequest, policy: ApprovalPolicy): boolean {
  if (request.status === 'rejected') return false
  const needed = approvalsNeeded(tierForRequest(request, policy))
  if (needed === 0) return true
  if (request.status === 'approved' || request.status === 'executed') return true
  return new Set(request.approvals).size >= needed
}

export function latestApproval(
  approvals: ApprovalRequest[],
  action: ConsequenceAction,
  targetId: string,
): ApprovalRequest | undefined {
  return approvals
    .filter((request) => request.action === action && request.targetId === targetId)
    .sort((a, b) => b.createdAt - a.createdAt)[0]
}
