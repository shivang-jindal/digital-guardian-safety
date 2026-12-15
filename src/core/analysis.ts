/**
 * Local analysis for text items that are not privacy scans or URL fetches.
 *
 * These are explainable heuristics, not classifiers: each result lists the
 * exact signals it found, its confidence stays below certainty, and the
 * limitations travel with the record.
 */

import { newId } from './ids'
import type { EvidenceItem, Outcome } from './types'

export interface LocalAnalysis {
  title: string
  outcome: Outcome
  confidence: number
  summary: string
  evidence: EvidenceItem[]
  recommendations: string[]
  limitations: string[]
}

function item(title: string, detail: string, result: EvidenceItem['result']): EvidenceItem {
  return { id: newId('ev'), title, detail, result }
}

interface Signal {
  weight: number
  test: RegExp
  title: string
  detail: string
  recommendation: string
  result: EvidenceItem['result']
}

const MESSAGE_SIGNALS: Signal[] = [
  {
    weight: 3,
    test: /\b(password|passcode|otp|one[- ]time (code|password)|login code|seed phrase|recovery phrase|private key|pin)\b/i,
    title: 'Credential request',
    detail: 'The message asks for a password, code, PIN or recovery phrase.',
    recommendation: 'Never share passwords, one-time codes or recovery phrases. Legitimate services do not ask for them.',
    result: 'fail',
  },
  {
    weight: 2,
    test: /\b(urgent|immediately|act now|final warning|within \d+ (minutes|hours)|account will be (closed|suspended|locked)|last chance)\b/i,
    title: 'Urgency pressure',
    detail: 'The message pushes for immediate action.',
    recommendation: 'Slow down. Verify the sender through an official channel before acting.',
    result: 'fail',
  },
  {
    weight: 2,
    test: /\b(gift card|bitcoin|usdt|crypto wallet|wire transfer|western union|payment required|invoice attached|claim your (prize|reward))\b/i,
    title: 'Payment or value transfer',
    detail: 'The message mentions an unusual payment method or a reward claim.',
    recommendation: 'Treat unexpected payment or prize requests as suspicious; confirm with the organisation directly.',
    result: 'fail',
  },
  {
    weight: 2,
    test: /\b(winner|you won|lottery|inheritance|unclaimed funds|selected as a winner)\b/i,
    title: 'Too-good-to-be-true offer',
    detail: 'The message claims an unexpected win or inheritance.',
    recommendation: 'Do not pay fees to receive a prize. Report the message instead.',
    result: 'fail',
  },
  {
    weight: 2,
    test: /\b(attached|attachment)\b|\.(zip|exe|scr|js|vbs)\b/i,
    title: 'Attachment pressure',
    detail: 'The message references an attachment or an executable file type.',
    recommendation: 'Do not open unexpected attachments; scan them with your own tools first.',
    result: 'fail',
  },
  {
    weight: 2,
    test: /\b(bank|paypal|microsoft|apple|amazon|netflix|government|police|court|tax office|irs)\b/i,
    title: 'Authority impersonation',
    detail: 'The message names an organisation that is commonly impersonated.',
    recommendation: 'Contact the organisation using a number or address you find yourself.',
    result: 'inconclusive',
  },
  {
    weight: 1,
    test: /\b(bit\.ly|t\.co|tinyurl|goo\.gl|ow\.ly|is\.gd|cutt\.ly)\b/i,
    title: 'Shortened link',
    detail: 'A shortened link hides its destination.',
    recommendation: 'Expand the link before opening it.',
    result: 'inconclusive',
  },
  {
    weight: 1,
    test: /https?:\/\//i,
    title: 'Link present',
    detail: 'The message contains a link; its destination was not fetched.',
    recommendation: 'Inspect the domain carefully; run a URL verification on the link itself.',
    result: 'inconclusive',
  },
  {
    weight: 2,
    test: /\b(you have been (hacked|compromised)|webcam|webcam was used|your device is infected|police case|legal action|arrest)\b/i,
    title: 'Threat or blackmail language',
    detail: 'The message threatens consequences to force a reaction.',
    recommendation: 'Do not reply or pay. Keep the message as evidence and use official reporting channels.',
    result: 'fail',
  },
]

export function analyzeMessage(text: string): LocalAnalysis {
  const matched = MESSAGE_SIGNALS.filter((signal) => signal.test.test(text))
  const score = matched.reduce((total, signal) => total + signal.weight, 0)
  const evidence = matched.map((signal) => item(signal.title, signal.detail, signal.result))
  if (evidence.length === 0) {
    evidence.push(item('Common pressure patterns', 'No urgency, credential, payment or prize pattern was found.', 'pass'))
  }

  const outcome: Outcome = score >= 4 ? 'fail' : score > 0 ? 'inconclusive' : 'pass'
  const recommendations = [...new Set(matched.map((signal) => signal.recommendation))]
  if (recommendations.length === 0) {
    recommendations.push('No action is implied, but verify the sender independently before replying with anything sensitive.')
  }

  return {
    title: 'Message check',
    outcome,
    confidence: outcome === 'fail' ? 0.7 : outcome === 'inconclusive' ? 0.45 : 0.4,
    summary:
      outcome === 'fail'
        ? 'Several common social-engineering signals appear together. Treat this message as unsafe until verified.'
        : outcome === 'inconclusive'
          ? 'Some suspicious signals were found. Verify the sender through an independent channel.'
          : 'No common pressure pattern was found. This is not proof that the message is trustworthy.',
    evidence,
    recommendations,
    limitations: [
      'Sender identity, headers and attachments are not inspected in this build.',
      'The check is a heuristic over the pasted text; a clean result is not a guarantee.',
      'Raw text is discarded after the run; only a masked preview and findings are stored.',
    ],
  }
}

const CLAIM_MARKERS: Array<{
  test: RegExp
  title: string
  detail: string
  result: EvidenceItem['result']
  recommendation: string
}> = [
  {
    test: /\b(always|never|guaranteed|100%|proven|miracle|cure|everyone knows|undeniable)\b/i,
    title: 'Absolute language',
    detail: 'The claim uses absolute wording that leaves no room for evidence.',
    result: 'fail',
    recommendation: 'Replace absolute wording with a testable statement and cite evidence.',
  },
  {
    test: /\b(experts say|scientists say|doctors say|studies show|research proves|many people believe)\b/i,
    title: 'Vague authority',
    detail: 'The claim appeals to unnamed experts or studies.',
    result: 'fail',
    recommendation: 'Ask which study, who wrote it, and where it was published.',
  },
  {
    test: /\b(shocking|conspiracy|they don't want you to know|hidden truth|mainstream media|secret cure)\b/i,
    title: 'Manipulative framing',
    detail: 'The claim uses conspiracy or outrage framing instead of evidence.',
    result: 'fail',
    recommendation: 'Look for primary sources rather than emotional framing.',
  },
  {
    test: /\b\d+(\.\d+)?%|\b\d+\s*(times|x)\s+(more|less)\b/i,
    title: 'Statistic without context',
    detail: 'A number is given without a source, sample or method.',
    result: 'inconclusive',
    recommendation: 'Check the original dataset and whether the comparison is fair.',
  },
]

export function analyzeClaim(text: string): LocalAnalysis {
  const hasSource = /(https?:\/\/|doi:\s*10\.|source:|published in|isbn|arxiv:)/i.test(text)
  const markers = CLAIM_MARKERS.filter((marker) => marker.test.test(text))
  const evidence: EvidenceItem[] = [
    hasSource
      ? item('Source present', 'The claim includes a link, DOI or named source.', 'pass')
      : item('Source missing', 'No link, DOI or named source appears in the claim.', 'fail'),
    ...markers.map((marker) => item(marker.title, marker.detail, marker.result)),
  ]
  const recommendations = markers.map((marker) => marker.recommendation)
  if (!hasSource) recommendations.push('Find the primary source before repeating this claim.')
  if (recommendations.length === 0) recommendations.push('Even with a source, check that it actually supports the claim.')

  return {
    title: 'Claim check',
    // Truth cannot be established locally, so this never reports a pass/fail verdict.
    outcome: 'inconclusive',
    confidence: 0.3,
    summary:
      'Claims cannot be verified locally. This check only surfaces missing sources, absolute wording and manipulative framing.',
    evidence,
    recommendations,
    limitations: [
      'No fact-checking or web search is performed; the claim text alone is inspected.',
      'A source being present does not mean the source supports the claim.',
      'Raw text is discarded after the run; only a masked preview and findings are stored.',
    ],
  }
}

export function analyzeMedia(fileName: string, mimeType: string): LocalAnalysis {
  return {
    title: `Media check: ${fileName || 'unnamed file'}`,
    outcome: 'unsupported',
    confidence: 0,
    summary: 'Media authenticity inspection is not supported in this build.',
    evidence: [
      item(
        'Media inspection',
        `Received metadata for ${fileName || 'an unnamed file'} (${mimeType || 'unknown type'}).`,
        'inconclusive',
      ),
    ],
    recommendations: [
      'Check the file with tools designed for media forensics and verify its origin independently.',
    ],
    limitations: [
      'Pixel-level media authenticity detection, deepfake scoring and metadata forensics are not implemented.',
      'The file itself is not read, stored or uploaded.',
    ],
  }
}
