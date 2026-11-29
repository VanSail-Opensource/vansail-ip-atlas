import { test } from 'node:test'
import assert from 'node:assert/strict'
import { normalizeSignal, queryLiveSignals, summarizeSignals, liveProviders } from '../app/lib/liveSignals.ts'
import { boundedText, SessionCache } from '../app/lib/browserRequests.ts'
import { detectPublicIP, egressMatch } from '../app/lib/publicAddress.ts'

const v6 = '2606:4700:4700::1111'
test('normalize IPv6 keys, ignore mismatched identities, and keep metadata outside the score', () => {
  const proxy = normalizeSignal('proxycheck', v6, { status: 'ok', '2606:4700:4700:0:0:0:0:1111': {
    network: { asn: 'AS13335', organisation: 'Cloudflare', type: 'Business' },
    detections: { vpn: true, risk: 0 },
  } })
  const lookup = normalizeSignal('ipwho', v6, { ip: v6, success: true, connection: { asn: 13335, org: 'Cloudflare' } })
  assert(proxy && lookup)
  assert.deepEqual(summarizeSignals(v6, [proxy, lookup]), {
    ip: v6, total: 9, available: 2, rated: 1, score: 10, reasons: ['vpn'],
    identity: { asn: 13335, organization: 'Cloudflare', usage: 'business', country: null },
  })
  assert.equal(summarizeSignals(v6, [lookup]).score, null)
  assert.equal(normalizeSignal('ipquery', v6, { ip: '1.1.1.1', risk: { risk_score: 99 } }), null)
  const other = normalizeSignal('iplocate', v6, { ip: v6, asn: { asn: 'AS15169', name: 'Other' }, company: { type: 'government' } })!
  assert.equal(summarizeSignals(v6, [proxy, other]).identity.usage, null)
  assert.equal(summarizeSignals(v6, [proxy, other]).identity.asn, null)
})
test('all providers run concurrently, as CORS requests, and unavailable responses do not lower risk', async () => {
  let calls = 0
  let release!: () => void
  const gate = new Promise<void>(resolve => { release = resolve })
  const mock: typeof fetch = async (url, init) => {
    assert.equal(init?.credentials, 'omit')
    assert.equal(init?.referrerPolicy, 'no-referrer')
    assert.equal(init?.mode, 'cors')
    assert(decodeURIComponent(String(url)).endsWith(v6))
    calls++
    await gate
    if (String(url).includes('api.ipquery.io')) return Response.json({ ip: v6, risk: { risk_score: 68, is_proxy: true } })
    if (String(url).includes('ipwho.is')) return Response.json({ ip: v6, connection: { asn: 13335 } })
    throw new TypeError('NetworkError')
  }
  const pending = queryLiveSignals(v6, mock)
  assert.equal(calls, liveProviders.length)
  release()
  const result = await pending
  assert.equal(result.score, 68)
  assert.equal(result.available, 2)
  assert.equal(result.rated, 1)
  assert.deepEqual(result.reasons, ['proxy'])
})
test('detection never presents IPv4 as IPv6 and bodies are bounded', async () => {
  assert.equal(await detectPublicIP(6, async () => Response.json({ ip: '1.1.1.1' })), null)
  assert.equal(await detectPublicIP(6, async () => Response.json({ ip: v6 })), v6)
  await assert.rejects(boundedText(new Response('a'.repeat(20)), 10), /invalid_response/)
})
test('session cache coalesces in-flight work, expires, and lets users refresh', async () => {
  let tick = 0, calls = 0
  const cache = new SessionCache<string, number>(2, () => tick)
  const task = async () => ++calls
  const request = cache.load('key', task, () => 10)
  assert.equal(cache.load('key', task, () => 10, true), request)
  assert.equal(await request, 1)
  assert.equal(await cache.load('key', task, () => 10), 1)
  tick = 11
  assert.equal(await cache.load('key', task, () => 10), 2)
  assert.equal(await cache.load('key', task, () => 10, true), 3)
})

import { decodeCandidate, discoverDNS, parseTrace } from '../app/lib/diagnostics.ts'

test('rejects fake traces and compares like protocols only', () => {
  assert.equal(parseTrace('<html>colo=HKG</html>'), null)
  assert.deepEqual(parseTrace('h=atlas.example\r\nip=2606:4700:4700:0:0:0:0:1111\r\ncolo=HKG\r\ntls=TLSv1.3\r\n'), {
    h: 'atlas.example', ip: v6, colo: 'HKG', tls: 'TLSv1.3',
  })
  assert.equal(egressMatch(v6, { 4: '1.1.1.1', 6: null }), 'unknown')
  assert.equal(egressMatch('1.0.0.1', { 4: '1.1.1.1', 6: null }), 'different')
  assert.deepEqual(decodeCandidate({ candidate: 'candidate:1 1 udp 1 1.1.1.1 1234 typ srflx', address: null, type: null }), { ip: '1.1.1.1', kind: 'srflx' })
  assert.equal(decodeCandidate({ candidate: 'candidate:1 1 udp 1 masked.local 1234 typ host', address: null, type: null }), null)
})
test('fresh resolver names expose independent observations without treating missing coverage as a leak', async () => {
  const probed: string[] = []
  const fixture: typeof fetch = async url => {
    probed.push(String(url))
    if (String(url).includes('.dns6.')) throw new TypeError('unavailable')
    return Response.json(String(url).includes('.u.fastly')
      ? { dns_resolver_info: { ip: '1.1.1.1', as_number: '13335', cc: 'AU' } }
      : { '1.1.1.1': ['AU', 'Australia', 'Cloudflare'] })
  }
  const dns = await discoverDNS(fixture)
  assert.equal(dns.responses, 2)
  assert.equal(dns.resolvers.length, 1)
  assert.equal(dns.resolvers[0]?.asn, 13335)
  await discoverDNS(fixture)
  assert.notEqual(probed[0], probed[3])
})
