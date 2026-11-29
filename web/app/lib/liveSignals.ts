import { asNumber, asRecord, browserJSON, familyOf, ipLiteral, label, SessionCache } from './browserRequests.ts'

export const liveProviders = [
  { id: 'ipquery', endpoint: 'https://api.ipquery.io/' },
  { id: 'proxycheck', endpoint: 'https://proxycheck.io/v3/' },
  { id: 'iplocate', endpoint: 'https://iplocate.io/api/lookup/' },
  { id: 'ipfastcheck', endpoint: 'https://ipfastcheck.com/short/' },
  { id: 'ipwho', endpoint: 'https://ipwho.is/' },
  { id: 'ffraud', endpoint: 'https://api.ffraud.com/public/ip/' },
  { id: 'layer3intel', endpoint: 'https://api.layer3intel.com/open/' },
  { id: 'myrealip', endpoint: 'https://myrealip.com/api/ip/' },
  { id: 'greynoise', endpoint: 'https://api.greynoise.io/v3/community/' },
] as const
type Provider = (typeof liveProviders)[number]['id']
type Usage = 'residential' | 'business' | 'mobile' | 'datacenter' | 'hosting' | 'education' | 'government'
type Signal = { asn: number | null; organization: string | null; usage: Usage | null; country: string | null; score: number | null; reasons: string[] }
export type LiveSignals = { ip: string; available: number; total: number; rated: number; score: number | null; reasons: string[]; identity: Pick<Signal, 'asn' | 'organization' | 'usage' | 'country'> }

const signalFloors: Record<string, number> = {
  botnet: 45, malware: 45, abuse: 30, fraud: 30, scanning: 15,
  proxy: 12, vpn: 10, tor: 15, datacenter: 5, hosting: 5, relay: 8,
}
function usageType(input: unknown): Usage | null {
  const type = label(input)?.toLowerCase().replace(/[_-]/g, ' ')
  if (!type) return null
  if (['residential', 'residential isp', 'consumer'].includes(type)) return 'residential'
  if (['business', 'enterprise', 'commercial', 'corporate'].includes(type)) return 'business'
  if (['mobile', 'cellular'].includes(type)) return 'mobile'
  if (['data center', 'datacenter'].includes(type)) return 'datacenter'
  if (['hosting', 'hosting provider'].includes(type)) return 'hosting'
  if (['education', 'educational', 'university'].includes(type)) return 'education'
  if (['government', 'governmental'].includes(type)) return 'government'
  return null
}
function percent(input: unknown): number | null {
  if (typeof input !== 'number' || !Number.isFinite(input) || input < 0 || input > 100) return null
  return Math.round(input)
}
const countryCode = (input: unknown) => typeof input === 'string' && /^[a-z]{2}$/i.test(input) ? input.toUpperCase() : null
type FlagMap = Record<string, unknown>

export function normalizeSignal(provider: Provider, ip: string, input: unknown): Signal | null {
  let row = asRecord(input)
  if (row.success === false || row.ok === false) return null
  if (provider === 'ipfastcheck') row = asRecord(row.data)
  if (provider === 'proxycheck') {
    if (row.status !== 'ok' && row.status !== 'warning') return null
    const key = Object.keys(row).find(key => ipLiteral(key) === ip)
    if (!key) return null
    row = asRecord(row[key])
  } else if (ipLiteral(row.ip) !== ip) return null
  const risk = asRecord(row.risk), location = asRecord(row.location), network = asRecord(row.network)
  const flags = asRecord(row.flags), detections = asRecord(row.detections), privacy = asRecord(row.privacy)
  const asn = asRecord(row.asn), geo = asRecord(row.geo), connection = asRecord(row.connection)
  const isp = asRecord(row.isp), net = asRecord(row.net)
  let number: unknown, name: unknown, type: unknown, country: unknown, score: unknown, signals: FlagMap = {}
  switch (provider) {
    case 'ipquery':
      number = isp.asn; name = isp.org ?? isp.isp; country = location.country_code; score = risk.risk_score
      type = risk.is_mobile === true ? 'mobile' : risk.is_datacenter === true ? 'datacenter' : null
      signals = { vpn: risk.is_vpn, tor: risk.is_tor, proxy: risk.is_proxy, datacenter: risk.is_datacenter }
      break
    case 'proxycheck':
      number = network.asn; name = network.organisation ?? network.provider; type = network.type
      country = location.country_code; score = detections.risk
      signals = { proxy: detections.proxy, vpn: detections.vpn, tor: detections.tor, hosting: detections.hosting,
        botnet: detections.compromised, scanning: detections.scraper }
      break
    case 'iplocate':
      number = asn.asn; name = asn.name; type = asRecord(row.company).type ?? asn.type
      if (!usageType(type) && privacy.is_hosting === true) type = 'hosting'
      country = row.country_code
      signals = { proxy: privacy.is_proxy, vpn: privacy.is_vpn, tor: privacy.is_tor, hosting: privacy.is_hosting,
        abuse: privacy.is_abuser, relay: privacy.is_icloud_relay }
      break
    case 'ipfastcheck':
      number = net.asn; name = net.isp ?? net.org; type = asRecord(row.usage).key ?? net.type
      country = geo.country_code; score = row.risk ?? asRecord(row.extra).fraud_score
      signals = { ...flags, fraud: flags.fraud === true || flags.scam === true ? true : flags.fraud ?? flags.scam }
      break
    case 'ipwho':
      number = connection.asn; name = connection.org ?? connection.isp; country = row.country_code
      break
    case 'ffraud':
      number = row.ASN ?? geo.asn; name = row.organization ?? row.ISP ?? geo.asn_org
      type = row.connection_type ?? asRecord(row.company).type; country = geo.country; score = row.fraud_score
      signals = { proxy: row.proxy === true || row.is_residential_proxy === true ? true : row.proxy ?? row.is_residential_proxy,
        vpn: row.vpn, tor: row.tor, hosting: row.hosting, abuse: row.is_abuser === true || row.recent_abuse === true ? true : row.is_abuser ?? row.recent_abuse, relay: row.relay }
      break
    case 'layer3intel':
      number = network.asn; name = network.name ?? network.company; type = usageType(row.type) ? row.type : flags.hosting === true ? 'hosting' : null; country = location.country; score = risk.score
      signals = { ...flags, abuse: asRecord(row.detections).abuse }
      break
    case 'myrealip':
      number = row.asn ?? label(row.org ?? row.isp)?.match(/^AS\d+\b/i)?.[0]; name = row.asn_name ?? row.org ?? row.isp
      type = row.connection_type; country = row.country_code ?? row.country; score = row.threat_score
      signals = { proxy: row.is_proxy, vpn: row.is_vpn, tor: row.is_tor, datacenter: row.is_datacenter, abuse: row.is_known_bad }
      break
    case 'greynoise':
      signals = { scanning: row.noise, abuse: row.classification === 'malicious' ? true : undefined }
      break
  }
  const reasons = Object.keys(signalFloors).filter(key => signals[key] === true)
  const reported = percent(score)
  const rated = reported !== null || Object.keys(signalFloors).some(key => typeof signals[key] === 'boolean')
  const result = { asn: asNumber(number), organization: label(name)?.replace(/^AS\d+\s+/i, '') || null,
    usage: usageType(type), country: countryCode(country), score: rated ? Math.max(reported ?? 0, ...reasons.map(key => signalFloors[key]!)) : null, reasons }
  return result.asn || result.organization || result.usage || result.country || result.score !== null ? result : null
}

function consensus<T>(values: readonly (T | null)[]): T | null {
  const counts = new Map<T, number>()
  let total = 0
  for (const value of values) if (value !== null) { counts.set(value, (counts.get(value) ?? 0) + 1); total++ }
  for (const [value, count] of counts) if (count * 2 > total) return value
  return null
}

export function summarizeSignals(ip: string, signals: readonly Signal[]): LiveSignals {
  const asn = consensus(signals.map(signal => signal.asn))
  const names = signals.filter(signal => signal.asn === asn && asn !== null).map(signal => signal.organization).filter(name => name !== null)
  const score = signals.flatMap(signal => signal.score === null ? [] : [signal.score])
  return {
    ip, total: liveProviders.length, available: signals.length, rated: score.length,
    score: score.length ? Math.max(...score) : null,
    reasons: [...new Set(signals.flatMap(signal => signal.reasons))].sort(),
    identity: { asn, organization: consensus(names), usage: consensus(signals.map(signal => signal.usage)), country: consensus(signals.map(signal => signal.country)) },
  }
}

export async function queryLiveSignals(ip: string, fetcher: typeof fetch = fetch): Promise<LiveSignals> {
  const canonical = ipLiteral(ip)
  if (!canonical) throw new Error('invalid_ip')
  const results = await Promise.allSettled(liveProviders.map(async provider =>
    // canonical is a parsed literal, never a URL component supplied by a user.
    // Some IPv6 handlers accept raw colons but do not decode escaped colons.
    normalizeSignal(provider.id, canonical, await browserJSON(provider.endpoint + canonical, 3_300, fetcher)),
  ))
  return summarizeSignals(canonical, results.flatMap(result => result.status === 'fulfilled' && result.value ? [result.value] : []))
}
const byIP = new SessionCache<string, LiveSignals>(24)
export const cachedLiveSignals = (ip: string) => byIP.get(ip)
export const liveSignals = (ip: string, refresh = false) => byIP.load(ip, () => queryLiveSignals(ip), data => data.available ? 5 * 60_000 : 45_000, refresh)

export type PublicAddresses = { 4: string | null; 6: string | null }
export const ipDetection = { 4: 'https://api4.ipify.org/?format=json', 6: 'https://api6.ipify.org/?format=json' } as const
export async function detectPublicIP(family: 4 | 6, fetcher: typeof fetch = fetch): Promise<string | null> {
  try {
    const ip = ipLiteral(asRecord(await browserJSON(ipDetection[family], 3_600, fetcher)).ip)
    return ip && familyOf(ip) === family ? ip : null
  } catch { return null }
}
