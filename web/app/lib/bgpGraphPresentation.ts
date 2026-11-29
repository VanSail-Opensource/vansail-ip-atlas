export const graphRelationshipLegend = [
  { key: 'transit_upstream', label: 'Upstream' },
  { key: 'peer', label: 'Peer' },
  { key: 'customer', label: 'Customer' },
  { key: 'sibling', label: 'Sibling' },
  { key: 'unknown', label: 'Unknown' },
] as const

export type GraphIdentity = { asn: number; name: string | null; organization: string | null }
export type GraphNodeName = { asn: number; label: string }
export const maxAdditionalGraphNames = 24 // The origin can also be missing a display name.

export function missingGraphNames(asns: readonly number[], identities: ReadonlyMap<number, string | undefined>): number[] {
  return [...new Set(asns)].filter(asn => !identities.get(asn)).slice(0, maxAdditionalGraphNames)
}

export function graphIdentityName(identity?: GraphIdentity): string | undefined {
  if (!identity) return undefined
  const name = identity.name?.trim(), organization = identity.organization?.trim()
  const bareASN = new RegExp(`^(?:AS\\s*)?${identity.asn}$`, 'i')
  return (name && !bareASN.test(name) ? name : undefined) || (organization && !bareASN.test(organization) ? organization : undefined)
}

// Layout remains fixed. Exports use the HTML label's available space too, but
// have no browser text-overflow to do the clipping for them.
export function fitGraphLabel(label: string, width: number, measure: (value: string) => number): string {
  if (measure(label) <= width) return label
  const ellipsis = '…'
  if (measure(ellipsis) > width) return ''
  let prefix = ''
  for (const { segment } of new Intl.Segmenter().segment(label)) {
    if (measure(prefix + segment + ellipsis) > width) break
    prefix += segment
  }
  return prefix.trimEnd() + ellipsis
}
