import { asRecord, browserJSON, familyOf, ipLiteral } from './browserRequests.ts'

export type PublicAddresses = { 4: string | null; 6: string | null }
export const ipDetection = { 4: 'https://api4.ipify.org/?format=json', 6: 'https://api6.ipify.org/?format=json' } as const

export async function detectPublicIP(family: 4 | 6, fetcher: typeof fetch = fetch): Promise<string | null> {
  try {
    const ip = ipLiteral(asRecord(await browserJSON(ipDetection[family], 3_600, fetcher)).ip)
    return ip && familyOf(ip) === family ? ip : null
  } catch { return null }
}

export function egressMatch(ip: string | null, addresses: PublicAddresses): 'match' | 'different' | 'unknown' {
  if (!ip) return 'unknown'
  const base = addresses[familyOf(ip)]
  return !base ? 'unknown' : base === ip ? 'match' : 'different'
}
