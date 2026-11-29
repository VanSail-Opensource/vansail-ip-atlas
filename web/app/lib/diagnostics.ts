import { asNumber, asRecord, boundedText, browserGet, browserJSON, familyOf, ipLiteral, label, SessionCache } from './browserRequests.ts'
import type { PublicAddresses } from './liveSignals.ts'

export const traceTargets = [
  { name: 'Atlas edge', host: 'This site', url: '/cdn-cgi/trace' },
  { name: 'Cloudflare', host: 'www.cloudflare.com', url: 'https://www.cloudflare.com/cdn-cgi/trace' },
  { name: 'ChatGPT', host: 'www.chatgpt.com', url: 'https://www.chatgpt.com/cdn-cgi/trace' },
  { name: 'NodeSeek', host: 'www.nodeseek.com', url: 'https://www.nodeseek.com/cdn-cgi/trace' },
  { name: '1.1.1.1', host: '1.1.1.1', url: 'https://1.1.1.1/cdn-cgi/trace' },
] as const
const traceKeys = ['colo', 'ip', 'loc', 'http', 'tls', 'kex', 'warp', 'gateway', 'rbi', 'sni', 'visit_scheme', 'h', 'fl', 'ts'] as const
export type Trace = Partial<Record<typeof traceKeys[number], string>>
export type Probe = { name: string; host: string; url: string; ms: number | null; node: string | null; ip: string | null; trace?: Trace; status: 'ok' | 'unavailable' | 'no-node' }

export function parseTrace(text: string): Trace | null {
  const entries = new Map(text.split(/\r?\n/).flatMap(line => {
    const equals = line.indexOf('=')
    return equals > 0 ? [[line.slice(0, equals), line.slice(equals + 1)] as const] : []
  }))
  const colo = entries.get('colo'), ip = ipLiteral(entries.get('ip'))
  if (!colo || !/^[A-Z]{3}$/.test(colo) || !ip) return null
  return Object.fromEntries(traceKeys.flatMap(key => {
    const value = key === 'ip' ? ip : label(entries.get(key))
    return value ? [[key, value]] : []
  }))
}

const traces = new SessionCache<string, Probe>(traceTargets.length)
export function traceProbe(target: typeof traceTargets[number], refresh = false): Promise<Probe> {
  return traces.load(target.url, async () => {
    const start = performance.now()
    try {
      const text = await boundedText(await browserGet(target.url), 4_096)
      const result = parseTrace(text)
      if (!result) throw new Error('no_trace')
      return { ...target, ms: Math.max(1, Math.round(performance.now() - start)), node: result.colo!, ip: result.ip!, trace: result, status: 'ok' }
    } catch {
      return { ...target, ms: null, node: null, ip: null, status: 'unavailable' }
    }
  }, result => result.status === 'ok' ? 3 * 60_000 : 45_000, refresh)
}

const edges = [
  { name: 'Fastly', host: 'any.pops.fastly-analytics.com', url: 'https://any.pops.fastly-analytics.com', header: 'x-served-by' },
  { name: 'CloudFront', host: 'cloudfront.net', url: 'https://djlzvy5xcvhxt.cloudfront.net/500b-bench.jpg', header: 'x-amz-cf-pop' },
  { name: 'jsDelivr', host: 'cdn.jsdelivr.net', url: 'https://cdn.jsdelivr.net/npm/latency-test', header: 'x-served-by' },
  { name: 'Akamai', host: 'akamai-cdn.perfops.io', url: 'https://akamai-cdn.perfops.io/500b-bench.jpg', header: 'server' },
  { name: 'Bunny', host: 'test.b-cdn.net', url: 'https://test.b-cdn.net', header: 'server' },
] as const
function edgeNode(name: string, value: string | null): string | null {
  if (name === 'Fastly' || name === 'jsDelivr')
    return value?.match(/cache-[a-z\d-]+-([A-Z]{3})(?=,?\s*$)/)?.[1] ?? null
  if (name === 'CloudFront') return value && /^[A-Z]{3}\d{1,4}(?:-P\d+)?$/.test(value) ? value : null
  if (name === 'Bunny') return value?.match(/^BunnyCDN-([A-Z0-9-]+)$/i)?.[1] ?? null
  // Request IDs and a generic AkamaiGHost server banner are not edge locations.
  return null
}
const cdnCache = new SessionCache<string, Probe[]>(1)
export function otherCDNs(refresh = false) {
  return cdnCache.load('other', () => Promise.all(edges.map(async target => {
    const { name, host, url } = target, start = performance.now()
    try {
      const response = await browserGet(url)
      const elapsed = Math.max(1, Math.round(performance.now() - start))
      const node = edgeNode(name, response.headers.get(target.header))
      void response.body?.cancel().catch(() => {})
      return { name, host, url, node, ip: null, ms: elapsed, status: node ? 'ok' : 'no-node' } satisfies Probe
    } catch {
      return { name, host, url, node: null, ip: null, ms: null, status: 'unavailable' } satisfies Probe
    }
  })), results => results.some(row => row.ms !== null) ? 3 * 60_000 : 45_000, refresh)
}

export type Resolver = { ip: string; asn: number | null; name: string | null; country: string | null }
export type DnsResult = { resolvers: Resolver[]; responses: number }
export function parseResolvers(kind: 'fastly' | 'browserleaks', value: unknown): Resolver[] {
  const rows = asRecord(value)
  if (kind === 'fastly') {
    const row = asRecord(rows.dns_resolver_info), ip = ipLiteral(row.ip)
    return ip ? [{ ip, asn: asNumber(row.as_number), name: label(row.as_name), country: label(row.cc) }] : []
  }
  return Object.entries(rows).slice(0, 32).flatMap(([key, value]) => {
    const ip = ipLiteral(key)
    return ip && Array.isArray(value) ? [{ ip, country: label(value[0]), name: label(value[2]), asn: null }] : []
  })
}

export async function discoverDNS(fetcher?: typeof fetch): Promise<DnsResult> {
  const token = crypto.randomUUID().replaceAll('-', '')
  const targets = [
    ['fastly', `https://${token}.u.fastly-analytics.com/debug_resolver`],
    ['browserleaks', `https://${token.slice(0, 12)}.dns4.browserleaks.net/`],
    ['browserleaks', `https://${token.slice(12, 24)}.dns6.browserleaks.net/`],
  ] as const
  const responses = await Promise.allSettled(targets.map(async ([kind, url]) => parseResolvers(kind, await browserJSON(url, 3_600, fetcher))))
  const resolvers = new Map<string, Resolver>()
  for (const result of responses) if (result.status === 'fulfilled') {
    for (const item of result.value) if (!resolvers.has(item.ip)) resolvers.set(item.ip, item)
  }
  return { resolvers: [...resolvers.values()], responses: responses.filter(result => result.status === 'fulfilled').length }
}

export type ICEObservation = { ip: string; kind: 'srflx' | 'host' }
export type RTCResult = { status: 'complete' | 'partial' | 'unavailable'; addresses: ICEObservation[]; masked: boolean }
export function decodeCandidate(candidate: Pick<RTCIceCandidate, 'candidate' | 'address' | 'type'>): ICEObservation | null {
  const fields = candidate.candidate.split(/\s+/)
  const kind = candidate.type ?? fields[7]
  const ip = ipLiteral(candidate.address ?? fields[4])
  return ip && (kind === 'srflx' || kind === 'host') ? { ip, kind } : null
}

export function gatherRTC(): Promise<RTCResult> {
  if (typeof RTCPeerConnection !== 'function') return Promise.resolve({ status: 'unavailable', addresses: [], masked: false })
  return new Promise(resolve => {
    let pc: RTCPeerConnection
    try { pc = new RTCPeerConnection({ iceServers: [{ urls: ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302'] }] }) }
    catch { resolve({ status: 'unavailable', addresses: [], masked: false }); return }
    const addresses = new Map<string, ICEObservation>()
    let masked = false, done = false
    const timer = setTimeout(() => finish('partial'), 4_500)
    function finish(status: RTCResult['status']) {
      if (done) return
      done = true; clearTimeout(timer); pc.close()
      resolve({ status, addresses: [...addresses.values()], masked })
    }
    pc.onicecandidate = ({ candidate }) => {
      if (!candidate) { finish('complete'); return }
      if ((candidate.address ?? candidate.candidate.split(/\s+/)[4])?.endsWith('.local')) masked = true
      const item = decodeCandidate(candidate)
      if (item) addresses.set(item.ip + ':' + item.kind, item)
    }
    pc.onicegatheringstatechange = () => { if (pc.iceGatheringState === 'complete') finish('complete') }
    void (async () => {
      try { pc.createDataChannel('atlas'); await pc.setLocalDescription(await pc.createOffer()) }
      catch { finish('unavailable') }
    })()
  })
}

export function egressMatch(ip: string | null, addresses: PublicAddresses): 'match' | 'different' | 'unknown' {
  if (!ip) return 'unknown'
  const base = addresses[familyOf(ip)]
  return !base ? 'unknown' : base === ip ? 'match' : 'different'
}
