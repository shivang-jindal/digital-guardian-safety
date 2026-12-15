// @vitest-environment node
import { createRequire } from 'node:module'

import { describe, expect, it } from 'vitest'

const require = createRequire(import.meta.url)
const { assertPublicHost, fetchGuarded, isBlockedAddress } = require('../electron/ssrf.cjs')

describe('address classification', () => {
  it('blocks private, loopback, link-local and mapped ranges', () => {
    const blocked = [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.5.4',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '0.0.0.0',
      '224.0.0.1',
      '::1',
      '::',
      'fc00::1',
      'fd12:3456::1',
      'fe80::1',
      'ff02::1',
      '::ffff:127.0.0.1',
      '::ffff:10.0.0.1',
      'not-an-ip',
    ]
    for (const address of blocked) expect(isBlockedAddress(address), address).toBe(true)
  })

  it('allows public addresses', () => {
    const allowed = ['8.8.8.8', '1.1.1.1', '93.184.216.34', '172.32.0.1', '2001:4860:4860::8888', '::ffff:8.8.8.8']
    for (const address of allowed) expect(isBlockedAddress(address), address).toBe(false)
  })
})

describe('host guard', () => {
  it('refuses localhost-style names and private literals', async () => {
    await expect(assertPublicHost('localhost')).rejects.toThrow('blocked-private-address')
    await expect(assertPublicHost('printer.local')).rejects.toThrow('blocked-private-address')
    await expect(assertPublicHost('127.0.0.1')).rejects.toThrow('blocked-private-address')
    await expect(assertPublicHost('[::1]')).rejects.toThrow('blocked-private-address')
    await expect(assertPublicHost('169.254.169.254')).rejects.toThrow('blocked-private-address')
  })

  it('accepts a public literal', async () => {
    await expect(assertPublicHost('8.8.8.8')).resolves.toBeUndefined()
  })
})

describe('guarded fetch', () => {
  it('rejects invalid and unsupported URLs', async () => {
    expect((await fetchGuarded('nonsense')).error).toBe('invalid-url')
    expect((await fetchGuarded('file:///etc/passwd')).error).toBe('unsupported-protocol')
    expect((await fetchGuarded('data:text/html,<h1>x</h1>')).error).toBe('unsupported-protocol')
  })

  it('rejects embedded credentials', async () => {
    const result = await fetchGuarded('http://user:pass@8.8.8.8/')
    expect(result.error).toBe('url-credentials-not-allowed')
  })

  it('blocks private targets before any network call', async () => {
    expect((await fetchGuarded('http://127.0.0.1:9/')).error).toBe('blocked-private-address')
    expect((await fetchGuarded('http://[::1]/')).error).toBe('blocked-private-address')
    expect((await fetchGuarded('http://localhost/')).error).toBe('blocked-private-address')
  })
})
