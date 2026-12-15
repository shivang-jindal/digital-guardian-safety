/** Typed failures: the UI shows an honest limitation instead of a fake success. */

export class ValidationError extends Error {
  readonly code = 'validation'
  constructor(message: string) {
    super(message)
    this.name = 'ValidationError'
  }
}

export class ApprovalRequiredError extends Error {
  readonly code = 'approval-required'
  constructor(public readonly requestId: string, message = 'Approval is required before this action can run.') {
    super(message)
    this.name = 'ApprovalRequiredError'
  }
}

export class ConfirmationRequiredError extends Error {
  readonly code = 'confirmation-required'
  constructor(message = 'Explicit confirmation is required for this action.') {
    super(message)
    this.name = 'ConfirmationRequiredError'
  }
}

export class PermissionError extends Error {
  readonly code = 'permission'
  constructor(message: string) {
    super(message)
    this.name = 'PermissionError'
  }
}

export class NotFoundError extends Error {
  readonly code = 'not-found'
  constructor(message: string) {
    super(message)
    this.name = 'NotFoundError'
  }
}

export class UnsupportedError extends Error {
  readonly code = 'unsupported'
  constructor(message: string) {
    super(message)
    this.name = 'UnsupportedError'
  }
}

export class NetworkDisabledError extends Error {
  readonly code = 'network-disabled'
  constructor(provider: string) {
    super(`"${provider}" needs network access but the vault is in local-only mode.`)
    this.name = 'NetworkDisabledError'
  }
}
