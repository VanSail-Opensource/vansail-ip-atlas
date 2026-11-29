const known: Record<string, string> = { vpn: 'VPN', tor: 'Tor', command_control: 'Command & control', subnet_context: 'Subnet context', asn_context: 'ASN context', datacenter: 'Data center', relay: 'Privacy relay' }
export const factLabel = (value?: string | null) => value && value !== 'unknown'
  ? known[value] ?? value.replaceAll('_', ' ').replace(/^./, first => first.toUpperCase())
  : 'Unknown'
export function riskDisplay(value: { score: number; confidence: string } | null | undefined): string {
  if (!value) return '—'
  return value.score === 0 && value.confidence !== 'unrated' ? '<1' : String(value.score)
}
