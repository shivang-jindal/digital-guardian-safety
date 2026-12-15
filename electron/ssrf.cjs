'use strict'

// SSRF guard for the optional URL verification fetch.
//
// Every hop (initial URL and each redirect) must be http/https, must not carry
// embedded credentials, and must resolve only to public addresses. Private,
// loopback, link-local, CGNAT, multicast and unique-local ranges are refused.
// The response is read with a hard byte cap and an abort timeout.

const dns = require('node:dns').promises
const net = require('node:net')

const IPV4_BLOCKS = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
]

function ipv4ToInt(address) {
  const parts = address.split('.').map(Number)
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0
}

function isBlockedIpv4(address) {
  const value = ipv4ToInt(address)
  if (value === null) return true
  for (const [base, bits] of IPV4_BLOCKS) {
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
    if ((value & mask) === (ipv4ToInt(base) & mask)) return true
  }
  return false
}

/** Parse an IPv6 literal into eight 16-bit groups, or null. */
function parseIpv6(address) {
  let text = address.toLowerCase()
  if (text.includes('%')) text = text.split('%')[0]
  const v4 = text.match(/(\d+\.\d+\.\d+\.\d+)$/)
  if (v4) {
    const value = ipv4ToInt(v4[1])
    if (value === null) return null
    text = `${text.slice(0, -v4[1].length)}${(value >>> 16).toString(16)}:${(value & 0xffff).toString(16)}`
  }
  if (text.split('::').length > 2) return null
  const [head, tail] = text.split('::')
  const headParts = head ? head.split(':').filter((part) => part !== '') : []
  const tailParts = tail ? tail.split(':').filter((part) => part !== '') : []
  const missing = 8 - headParts.length - tailParts.length
  if (text.includes('::') ? missing < 0 : missing !== 0) return null
  const groups = [...headParts, ...Array(text.includes('::') ? missing : 0).fill('0'), ...tailParts]
  if (groups.length !== 8) return null
  const parsed = groups.map((group) => parseInt(group, 16))
  return parsed.some((group) => Number.isNaN(group)) ? null : parsed
}

function isBlockedIpv6(address) {
  const groups = parseIpv6(address)
  if (!groups) return true
  // :: and ::1
  if (groups.slice(0, 7).every((group) => group === 0) && (groups[7] === 0 || groups[7] === 1)) return true
  // IPv4-mapped ::ffff:0:0/96
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    const v4 = `${groups[6] >>> 8}.${groups[6] & 255}.${groups[7] >>> 8}.${groups[7] & 255}`
    return isBlockedIpv4(v4)
  }
  // NAT64 64:ff9b::/96 embeds an IPv4 address
  if (groups[0] === 0x64 && groups[1] === 0xff9b && groups.slice(2, 6).every((group) => group === 0)) {
    const v4 = `${groups[6] >>> 8}.${groups[6] & 255}.${groups[7] >>> 8}.${groups[7] & 255}`
    return isBlockedIpv4(v4)
  }
  // unique-local fc00::/7
  if ((groups[0] & 0xfe00) === 0xfc00) return true
  // link-local fe80::/10
  if ((groups[0] & 0xffc0) === 0xfe80) return true
  // multicast ff00::/8
  if ((groups[0] & 0xff00) === 0xff00) return true
  return false
}

function isBlockedAddress(address) {
  const family = net.isIP(address)
  if (family === 4) return isBlockedIpv4(address)
  if (family === 6) return isBlockedIpv6(address)
  return true
}

/** Throws 'blocked-private-address' or 'dns-resolution-failed'. */
async function assertPublicHost(hostname) {
  const host = String(hostname).replace(/^\[|\]$/g, '').toLowerCase()
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new Error('blocked-private-address')
  }
  if (net.isIP(host)) {
    if (isBlockedAddress(host)) throw new Error('blocked-private-address')
    return
  }
  let records
  try {
    records = await dns.lookup(host, { all: true, verbatim: true })
  } catch {
    throw new Error('dns-resolution-failed')
  }
  if (records.length === 0) throw new Error('dns-resolution-failed')
  for (const record of records) {
    if (isBlockedAddress(record.address)) throw new Error('blocked-private-address')
  }
}

async function readLimited(response, maxBytes) {
  if (!response.body) return { text: '', truncated: false }
  const reader = response.body.getReader()
  const chunks = []
  let received = 0
  let truncated = false
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    if (!value) continue
    received += value.byteLength
    if (received > maxBytes) {
      const remaining = maxBytes - (received - value.byteLength)
      if (remaining > 0) chunks.push(value.subarray(0, remaining))
      truncated = true
      try {
        await reader.cancel()
      } catch {
        // best effort
      }
      break
    }
    chunks.push(value)
  }
  const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0)
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  return { text: new TextDecoder('utf-8', { fatal: false }).decode(merged), truncated }
}

async function fetchGuarded(rawUrl, options = {}) {
  const timeoutMs = options.timeoutMs ?? 8000
  const maxBytes = options.maxBytes ?? 512 * 1024
  const maxRedirects = options.maxRedirects ?? 3
  let current
  try {
    current = new URL(String(rawUrl))
  } catch {
    return { ok: false, error: 'invalid-url' }
  }
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    for (let hop = 0; hop <= maxRedirects; hop += 1) {
      if (current.protocol !== 'http:' && current.protocol !== 'https:') {
        return { ok: false, error: 'unsupported-protocol' }
      }
      if (current.username || current.password) return { ok: false, error: 'url-credentials-not-allowed' }
      await assertPublicHost(current.hostname)
      const response = await fetch(current, {
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          accept: 'text/html,text/plain;q=0.9,*/*;q=0.1',
          'user-agent': 'DigitalGuardianSafety/0.1 (local verifier)',
        },
      })
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location')
        if (!location) {
          return {
            ok: true,
            status: response.status,
            finalUrl: current.href,
            contentType: response.headers.get('content-type') ?? '',
            text: '',
            truncated: false,
          }
        }
        let next
        try {
          next = new URL(location, current)
        } catch {
          return { ok: false, error: 'invalid-redirect' }
        }
        current = next
        continue
      }
      const contentType = response.headers.get('content-type') ?? ''
      const { text, truncated } = await readLimited(response, maxBytes)
      return { ok: true, status: response.status, finalUrl: current.href, contentType, text, truncated }
    }
    return { ok: false, error: 'too-many-redirects' }
  } catch (error) {
    if (error && error.name === 'AbortError') return { ok: false, error: 'timeout' }
    const message = error && error.message ? error.message : 'fetch-failed'
    if (message === 'blocked-private-address' || message === 'dns-resolution-failed') {
      return { ok: false, error: message }
    }
    return { ok: false, error: `fetch-failed: ${message}` }
  } finally {
    clearTimeout(timer)
  }
}

module.exports = {
  assertPublicHost,
  fetchGuarded,
  isBlockedAddress,
  isBlockedIpv4,
  isBlockedIpv6,
}
