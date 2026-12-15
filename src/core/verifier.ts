/**
 * Local verification primitives.
 *
 * URL inspection combines address-shape checks with an optional, explicitly
 * opted-in fetch. The fetch itself is executed by the Electron main process,
 * which blocks private/loopback/link-local targets, enforces size and time
 * limits, and follows at most a few redirects. In a browser (or in tests with
 * no fetcher) the verifier stays honest and returns "inconclusive".
 *
 * Privacy scanning is purely local and only ever exposes masked values. The
 * raw matched text never leaves this module and is never persisted.
 */

import { newId } from './ids'
import type { EvidenceItem, Finding, Outcome } from './types'

export interface UrlFetchResponse {
  ok: boolean
  status?: number
  finalUrl?: string
  contentType?: string
  text?: string
  truncated?: boolean
  error?: string
}

export type UrlFetcher = (url: string) => Promise<UrlFetchResponse>

export interface UrlVerification {
  outcome: Outcome
  confidence: number
  summary: string
  evidence: EvidenceItem[]
  recommendations: string[]
  limitations: string[]
  threats: string[]
  credibility: 'high' | 'medium' | 'low' | 'unknown'
  networkUsed: boolean
  pageTitle?: string
}

export interface PrivacyScan {
  outcome: Outcome
  confidence: number
  summary: string
  findings: Finding[]
  maskedText: string
  recommendations: string[]
  limitations: string[]
}

const SHORTENER_HOSTS = new Set([
  'bit.ly',
  't.co',
  'tinyurl.com',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
])

const MAX_PREVIEW = 180

function evidence(title: string, detail: string, result: EvidenceItem['result']): EvidenceItem {
  return { id: newId('ev'), title, detail, result }
}

export function truncate(text: string, limit = MAX_PREVIEW): string {
  const clean = text.replace(/\s+/g, ' ').trim()
  return clean.length <= limit ? clean : `${clean.slice(0, limit - 1)}…`
}

/** Keep a short shape of a value; never enough to reconstruct it. */
export function maskValue(value: string): string {
  const clean = value.trim()
  if (clean.length <= 4) return '*'.repeat(Math.max(clean.length, 1))
  const keep = Math.min(2, Math.floor(clean.length / 4))
  return `${clean.slice(0, keep)}${'*'.repeat(Math.max(3, clean.length - keep * 2))}${clean.slice(-keep)}`
}

/** URL preview that never persists credentials, query values or fragments. */
export function previewUrl(raw: string): string {
  try {
    const url = new URL(raw)
    const queryKeys = [...url.searchParams.keys()]
    const query = queryKeys.length > 0 ? `?${queryKeys.map((key) => `${key}=<redacted>`).join('&')}` : ''
    return truncate(`${url.protocol}//${url.host}${url.pathname}${query}`, 160)
  } catch {
    return truncate(raw.replace(/[?#].*$/, ''), 160)
  }
}

function parseIpv4(host: string): number[] | null {
  const parts = host.split('.')
  if (parts.length !== 4) return null
  const numbers = parts.map(Number)
  if (numbers.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null
  return numbers
}

function isPrivateIpv4(host: string): boolean {
  const parts = parseIpv4(host)
  if (!parts) return false
  const [a, b] = parts
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224
  )
}

function isPrivateHostLiteral(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase()
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    return true
  }
  if (parseIpv4(host)) return isPrivateIpv4(host)
  if (host === '::' || host === '::1' || host.startsWith('fc') || host.startsWith('fd')) return true
  if (host.startsWith('fe8') || host.startsWith('fe9') || host.startsWith('fea') || host.startsWith('feb')) return true
  if (host.startsWith('ff')) return true
  if (host.startsWith('::ffff:')) return isPrivateIpv4(host.slice('::ffff:'.length))
  return false
}

interface DocumentInfo {
  title: string
  visibleTextLength: number
  passwordInputs: number
  formCount: number
  crossOriginPasswordForm: boolean
  iframeCount: number
  metaRefresh: boolean
  seedPhraseLanguage: boolean
  accountVerificationLanguage: boolean
  walletLanguage: boolean
}

function decodeEntities(text: string): string {
  return text
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#(\d+);/g, (_match, code: string) => String.fromCharCode(Number(code)))
}

export function extractDocumentInfo(html: string, pageUrl: string): DocumentInfo {
  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html)
  const title = truncate(decodeEntities(titleMatch?.[1] ?? '').replace(/\s+/g, ' '), 80)
  const withoutScripts = html
    .replace(/<script\b[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript\b[\s\S]*?<\/noscript>/gi, ' ')
  const visibleText = decodeEntities(withoutScripts.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim()
  const lowerText = visibleText.toLowerCase()

  let passwordInputs = 0
  let formCount = 0
  let crossOriginPasswordForm = false
  let pageHost = ''
  try {
    pageHost = new URL(pageUrl).hostname
  } catch {
    pageHost = ''
  }
  for (const match of html.matchAll(/<form\b[^>]*>[\s\S]*?<\/form>/gi)) {
    formCount += 1
    const form = match[0]
    const hasPassword = /<input\b[^>]*type\s*=\s*["']?password/i.test(form)
    if (hasPassword) passwordInputs += 1
    if (!hasPassword) continue
    const action = /<form\b[^>]*\baction\s*=\s*["']([^"']*)["']/i.exec(form)?.[1] ?? ''
    try {
      const actionUrl = new URL(action, pageUrl)
      if (pageHost && actionUrl.hostname && actionUrl.hostname !== pageHost) crossOriginPasswordForm = true
    } catch {
      // A missing or relative action stays on the same origin.
    }
  }
  if (passwordInputs === 0) {
    passwordInputs = (html.match(/<input\b[^>]*type\s*=\s*["']?password/gi) ?? []).length
  }

  return {
    title,
    visibleTextLength: visibleText.length,
    passwordInputs,
    formCount,
    crossOriginPasswordForm,
    iframeCount: (html.match(/<iframe\b/gi) ?? []).length,
    metaRefresh: /<meta\b[^>]*http-equiv\s*=\s*["']?refresh/i.test(html),
    seedPhraseLanguage: /\b(seed phrase|recovery phrase|private key|mnemonic|secret phrase)\b/i.test(lowerText),
    accountVerificationLanguage:
      /\b(verify your account|account (?:is |has been )?(?:suspended|locked|limited)|unusual activity|confirm your identity)\b/i.test(
        lowerText,
      ),
    walletLanguage: /\b(connect wallet|walletconnect|airdrop|claim your tokens)\b/i.test(lowerText),
  }
}

export interface VerifyUrlOptions {
  allowFetch?: boolean
  fetcher?: UrlFetcher
}

/** Inspect one URL. Never throws; every failure becomes an honest result. */
export async function verifyUrl(raw: string, options: VerifyUrlOptions = {}): Promise<UrlVerification> {
  const limitations = [
    'Only address shape and a raw HTML response can be inspected locally; JavaScript is not executed.',
    'No reputation, blocklist or certificate-transparency service is consulted.',
    'A clean result means no local red flag was found. It is not a guarantee that the URL is safe.',
  ]
  const recommendations = ['If you must visit a doubtful link, use an isolated browser profile and never enter credentials.']

  let url: URL
  try {
    url = new URL(raw.trim())
  } catch {
    return {
      outcome: 'fail',
      confidence: 0.9,
      summary: 'The value is not a valid absolute URL, so it cannot be verified.',
      evidence: [evidence('URL parsing', 'Use an absolute URL such as https://example.com/page.', 'fail')],
      recommendations: ['Check for typos and include the scheme (https://).'],
      limitations,
      threats: ['Invalid URL'],
      credibility: 'unknown',
      networkUsed: false,
    }
  }

  const host = url.hostname.replace(/^\[|\]$/g, '')
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return {
      outcome: 'fail',
      confidence: 0.95,
      summary: `Only http and https URLs can be checked; this one uses ${url.protocol}.`,
      evidence: [evidence('Protocol', `Unsupported protocol ${url.protocol}`, 'fail')],
      recommendations: ['Use an http(s) link; do not open file:, data: or javascript: URLs from untrusted sources.'],
      limitations,
      threats: ['Unsupported protocol'],
      credibility: 'unknown',
      networkUsed: false,
    }
  }

  const evidenceItems: EvidenceItem[] = [
    evidence('Host', `Target host: ${host || '(empty)'}`, 'pass'),
    evidence('Scheme', url.protocol === 'https:' ? 'HTTPS is used.' : 'Plain HTTP is used; traffic is not encrypted.', url.protocol === 'https:' ? 'pass' : 'fail'),
  ]
  const threats: string[] = []
  const privateTarget = isPrivateHostLiteral(host)

  if (privateTarget) {
    evidenceItems.push(
      evidence('Address range', 'The host is a private, loopback or link-local address.', 'fail'),
    )
    threats.push('Private or loopback address')
    recommendations.push('Do not fetch internal addresses; they are not part of a public verification.')
  }
  if (url.username || url.password) {
    evidenceItems.push(evidence('Embedded credentials', 'The URL contains a username or password.', 'fail'))
    threats.push('Credentials embedded in URL')
  }
  if (host.startsWith('xn--') || host.includes('.xn--')) {
    evidenceItems.push(evidence('Punycode host', 'The host contains an internationalized (xn--) label; check how it renders.', 'inconclusive'))
    recommendations.push('Decode the punycode label before trusting the domain.')
  }
  if (SHORTENER_HOSTS.has(host.toLowerCase())) {
    evidenceItems.push(evidence('Link shortener', 'The final destination is hidden behind a shortener.', 'inconclusive'))
    recommendations.push('Expand the short link and inspect the destination first.')
  }
  if (url.href.length > 200) {
    evidenceItems.push(evidence('Very long URL', 'Long URLs can hide the real destination.', 'inconclusive'))
  }
  if (url.port && url.port !== '80' && url.port !== '443') {
    evidenceItems.push(evidence('Non-standard port', `The URL targets port ${url.port}.`, 'inconclusive'))
  }

  if (privateTarget) {
    return {
      outcome: 'fail',
      confidence: 0.95,
      summary: 'The URL targets a private or loopback address and was not fetched.',
      evidence: evidenceItems,
      recommendations,
      limitations,
      threats,
      credibility: 'low',
      networkUsed: false,
    }
  }

  if (!options.allowFetch) {
    return {
      outcome: 'inconclusive',
      confidence: 0.3,
      summary: 'Address shape checked. No content was fetched, so no page-level evidence exists.',
      evidence: [...evidenceItems, evidence('Fetch', 'Fetching was not allowed for this submission.', 'inconclusive')],
      recommendations,
      limitations: [...limitations, 'No network request was made; enable the per-submission fetch option to inspect the page.'],
      threats,
      credibility: 'low',
      networkUsed: false,
    }
  }

  const fetcher = options.fetcher
  if (!fetcher) {
    return {
      outcome: 'inconclusive',
      confidence: 0.25,
      summary: 'Address shape checked. URL fetching is not available in this environment.',
      evidence: [...evidenceItems, evidence('Fetch', 'No guarded fetcher is available in this build.', 'inconclusive')],
      recommendations,
      limitations: [
        ...limitations,
        'The browser build cannot fetch arbitrary URLs; the desktop app performs the SSRF-guarded fetch in its main process.',
      ],
      threats,
      credibility: 'low',
      networkUsed: false,
    }
  }

  let response: UrlFetchResponse
  try {
    response = await fetcher(url.href)
  } catch (error) {
    response = { ok: false, error: error instanceof Error ? error.message : 'fetch-failed' }
  }

  if (!response.ok) {
    const code = response.error ?? 'fetch-failed'
    const blocked = code === 'blocked-private-address'
    const failed = blocked || code === 'url-credentials-not-allowed' || code === 'unsupported-protocol'
    return {
      outcome: failed ? 'fail' : 'inconclusive',
      confidence: failed ? 0.85 : 0.25,
      summary: blocked
        ? 'The fetch was refused because the destination resolves to a private, loopback or link-local address.'
        : failed
          ? `The fetch was refused: ${code}.`
          : `The page could not be fetched (${code}); nothing can be concluded about its content.`,
      evidence: [
        ...evidenceItems,
        evidence('Fetch', `Result: ${code}`, failed ? 'fail' : 'inconclusive'),
      ],
      recommendations,
      limitations,
      threats: blocked ? [...threats, 'Private network target'] : threats,
      credibility: 'low',
      networkUsed: true,
    }
  }

  const status = response.status ?? 0
  const html = response.text ?? ''
  const contentType = response.contentType ?? ''
  const pageUrl = response.finalUrl ?? url.href
  let pageHost = pageUrl
  try {
    pageHost = new URL(pageUrl).host
  } catch {
    pageHost = truncate(pageUrl, 60)
  }
  const fetchedEvidence = [...evidenceItems]
  fetchedEvidence.push(
    evidence(
      'Fetch',
      `HTTP ${status} from ${pageHost}${response.truncated ? ' (response truncated at the size limit)' : ''}.`,
      status >= 200 && status < 300 ? 'pass' : 'inconclusive',
    ),
  )

  const textLike = contentType === '' || /text\/|application\/(xhtml|xml|json)/i.test(contentType)
  if (!textLike) {
    return {
      outcome: 'inconclusive',
      confidence: 0.3,
      summary: `The response is ${contentType || 'an unknown content type'}; only text documents can be inspected.`,
      evidence: fetchedEvidence,
      recommendations,
      limitations,
      threats,
      credibility: 'low',
      networkUsed: true,
    }
  }

  const info = extractDocumentInfo(html, pageUrl)
  const pageEvidence: EvidenceItem[] = []
  if (info.title) pageEvidence.push(evidence('Page title', info.title, 'pass'))
  if (status >= 400) {
    pageEvidence.push(evidence('HTTP status', `The server answered ${status}; the page content could not be verified.`, 'inconclusive'))
  }
  if (info.visibleTextLength < 40) {
    pageEvidence.push(evidence('Readable text', 'Very little readable text was returned.', 'inconclusive'))
  }
  if (info.passwordInputs > 0) {
    pageEvidence.push(
      evidence(
        'Password field',
        'The page contains a password input. Legitimate login pages do too; compare the domain before typing.',
        'inconclusive',
      ),
    )
  }
  if (info.crossOriginPasswordForm) {
    pageEvidence.push(
      evidence('Cross-origin password form', 'A password form posts to a different host than the page.', 'fail'),
    )
    threats.push('Credentials posted cross-origin')
  }
  if (info.seedPhraseLanguage) {
    pageEvidence.push(
      evidence('Recovery phrase request', 'The text mentions a seed/recovery phrase or private key.', 'fail'),
    )
    threats.push('Possible recovery-phrase request')
  }
  if (info.accountVerificationLanguage && info.passwordInputs > 0) {
    pageEvidence.push(
      evidence('Account-verification pressure', 'Verification language appears together with a password field.', 'fail'),
    )
    threats.push('Account-verification pressure')
  }
  if (info.walletLanguage) {
    pageEvidence.push(evidence('Wallet language', 'The page mentions wallets, airdrops or token claims.', 'inconclusive'))
  }
  if (info.iframeCount > 0) {
    pageEvidence.push(evidence('Embedded frames', `${info.iframeCount} iframe(s) are present; embedded content was not inspected.`, 'inconclusive'))
  }
  if (info.metaRefresh) {
    pageEvidence.push(evidence('Meta refresh', 'The page can redirect itself with a meta refresh.', 'inconclusive'))
  }
  if (response.truncated) {
    pageEvidence.push(evidence('Truncated response', 'Only the first part of the response was inspected.', 'inconclusive'))
  }

  const hasFailure = pageEvidence.some((item) => item.result === 'fail')
  const hasInconclusive = pageEvidence.some((item) => item.result === 'inconclusive')
  const outcome: Outcome = hasFailure ? 'fail' : status >= 200 && status < 300 && !hasInconclusive ? 'pass' : 'inconclusive'

  return {
    outcome,
    confidence: outcome === 'fail' ? 0.75 : outcome === 'pass' ? 0.5 : 0.35,
    summary:
      outcome === 'fail'
        ? 'The fetched page contains a local red flag. Do not enter credentials or recovery phrases.'
        : outcome === 'pass'
          ? 'The page was fetched and no local red flag was found. This is not a safety guarantee.'
          : 'The page was fetched, but the evidence is incomplete or ambiguous.',
    evidence: [...fetchedEvidence, ...pageEvidence],
    recommendations,
    limitations,
    threats,
    credibility: outcome === 'fail' ? 'medium' : outcome === 'pass' ? 'medium' : 'low',
    networkUsed: true,
    pageTitle: info.title || undefined,
  }
}

// ---- privacy scanning ------------------------------------------------------

interface Matcher {
  kind: Finding['kind']
  label: string
  severity: Finding['severity']
  pattern: RegExp
  validate?: (value: string) => boolean
  valueGroup?: number
}

function luhn(value: string): boolean {
  const digits = value.replace(/\D/g, '')
  if (digits.length < 13 || digits.length > 19) return false
  let sum = 0
  let double = false
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index])
    if (double) {
      digit *= 2
      if (digit > 9) digit -= 9
    }
    sum += digit
    double = !double
  }
  return sum % 10 === 0
}

function validIpv4(value: string): boolean {
  return parseIpv4(value) !== null
}

const MATCHERS: Matcher[] = [
  {
    kind: 'secret',
    label: 'Private key header',
    severity: 'high',
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
  },
  {
    kind: 'secret',
    label: 'Cloud access key',
    severity: 'high',
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    kind: 'secret',
    label: 'Assigned credential',
    severity: 'high',
    pattern: /(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?([A-Za-z0-9_-]{12,})/gi,
    valueGroup: 1,
  },
  {
    kind: 'ssn',
    label: 'Social Security number pattern',
    severity: 'high',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    kind: 'card',
    label: 'Payment card number',
    severity: 'high',
    pattern: /\b(?:\d[ -]?){12,18}\d\b/g,
    validate: luhn,
  },
  {
    kind: 'iban',
    label: 'IBAN-like account number',
    severity: 'medium',
    pattern: /\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/g,
  },
  {
    kind: 'email',
    label: 'Email address',
    severity: 'medium',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    kind: 'ip',
    label: 'IP address',
    severity: 'low',
    pattern: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    validate: validIpv4,
  },
  {
    kind: 'phone',
    label: 'Phone number',
    severity: 'medium',
    pattern: /(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{3}[\s.-]\d{3,4}[\s.-]\d{3,4}/g,
  },
]

const SEVERITY_RANK: Record<Finding['severity'], number> = { high: 3, medium: 2, low: 1 }

function kindDetail(kind: Finding['kind']): string {
  switch (kind) {
    case 'ssn':
      return 'Matched a government-identifier pattern. The original value is never stored.'
    case 'card':
      return 'Matched a payment-card pattern that passes the Luhn check. The original value is never stored.'
    case 'email':
      return 'Matched an email address pattern. The original value is never stored.'
    case 'ip':
      return 'Matched an IPv4 address pattern. The original value is never stored.'
    case 'phone':
      return 'Matched a phone-number pattern. The original value is never stored.'
    case 'iban':
      return 'Matched an IBAN-like pattern. The original value is never stored.'
    case 'secret':
      return 'Matched a credential-like pattern. Rotate it if it is real; the original value is never stored.'
  }
}

interface RawMatch {
  start: number
  end: number
  value: string
  matcher: Matcher
}

export function scanPrivacy(text: string): PrivacyScan {
  const matches: RawMatch[] = []
  for (const matcher of MATCHERS) {
    const pattern = new RegExp(matcher.pattern.source, matcher.pattern.flags)
    for (const match of text.matchAll(pattern)) {
      const rawValue = matcher.valueGroup ? match[matcher.valueGroup] : match[0]
      if (!rawValue) continue
      if (matcher.validate && !matcher.validate(rawValue)) continue
      const offset = matcher.valueGroup ? match[0].indexOf(rawValue) : 0
      matches.push({
        start: (match.index ?? 0) + Math.max(offset, 0),
        end: (match.index ?? 0) + Math.max(offset, 0) + rawValue.length,
        value: rawValue,
        matcher,
      })
    }
  }

  matches.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start
    const severity = SEVERITY_RANK[b.matcher.severity] - SEVERITY_RANK[a.matcher.severity]
    if (severity !== 0) return severity
    return b.end - b.start - (a.end - a.start)
  })

  const kept: RawMatch[] = []
  let lastEnd = -1
  for (const match of matches) {
    if (match.start < lastEnd) continue
    kept.push(match)
    lastEnd = match.end
  }

  const findings: Finding[] = kept.slice(0, 25).map((match) => ({
    id: newId('finding'),
    kind: match.matcher.kind,
    label: match.matcher.label,
    severity: match.matcher.severity,
    masked: maskValue(match.value),
    detail: kindDetail(match.matcher.kind),
  }))

  let maskedText = text
  for (const match of [...kept].sort((a, b) => b.start - a.start)) {
    maskedText = `${maskedText.slice(0, match.start)}${maskValue(match.value)}${maskedText.slice(match.end)}`
  }

  const kinds = new Set(kept.map((match) => match.matcher.kind))
  const recommendations: string[] = []
  if (kinds.has('secret')) recommendations.push('Rotate the exposed credential and remove it before sharing this text.')
  if (kinds.has('card') || kinds.has('iban')) recommendations.push('Remove payment details before sharing or storing this text.')
  if (kinds.has('ssn') || kinds.has('email') || kinds.has('phone') || kinds.has('ip')) {
    recommendations.push('Mask personal identifiers before pasting this text into any tool or message.')
  }
  if (recommendations.length === 0) recommendations.push('Nothing matched. Still review the text before sharing it.')

  const outcome: Outcome = findings.length > 0 ? 'fail' : 'pass'
  return {
    outcome,
    confidence: findings.length > 0 ? 0.85 : 0.35,
    summary:
      findings.length > 0
        ? `${findings.length} privacy pattern(s) matched. Values are masked and the raw text is not stored.`
        : 'No known privacy pattern matched. This is not proof that the text is safe to share.',
    findings,
    maskedText: truncate(maskedText),
    recommendations,
    limitations: [
      'Pattern matching is heuristic: it can miss unusual formats and can flag harmless lookalikes.',
      'Only masked values and a masked preview are stored; the raw text is discarded after this run.',
    ],
  }
}

export interface PrivacyVerificationResult {
  outcome: Outcome
  confidence: number
  findings: Finding[]
  recommendations: string[]
  summary: string
  limitations: string[]
}

export function verifyPrivacyText(text: string): PrivacyVerificationResult {
  const scan = scanPrivacy(text)
  return {
    outcome: scan.outcome,
    confidence: scan.confidence,
    findings: scan.findings,
    recommendations: scan.recommendations,
    summary: scan.summary,
    limitations: scan.limitations,
  }
}
