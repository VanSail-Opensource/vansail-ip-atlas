<script setup lang="ts">
import { graphIdentityName, type GraphIdentity } from '~/lib/bgpGraphPresentation'
const { data, error, loading, current, origin, now, loadGraphNames } = useAtlas()
const selected = computed(() => origin.value ?? data.value?.bgp.origins[0] ?? (current.value.startsWith('AS') ? Number(current.value.slice(2)) : null))
const identities = computed<GraphIdentity[]>(() => {
  const answer = data.value
  if (!answer) return []
  const rows = new Map<number, GraphIdentity>(answer.asns.map(row => [row.asn, row]))
  // An IPv4 origin may be identified by the network record even when its ASN
  // aggregate has no display name. Only use the label for a sole matching origin.
  const network = answer.network
  if (selected.value != null && network?.origins.length === 1 && network.origins[0] === selected.value && !graphIdentityName(rows.get(selected.value))) {
    rows.set(selected.value, { asn: selected.value, name: null, organization: network.organization ?? network.isp })
  }
  return [...rows.values()]
})
function choose(event: Event) {
  const value = (event.target as HTMLSelectElement).value
  void navigateTo(`/ip/bgp?q=${encodeURIComponent(current.value)}&origin=AS${value}`)
}
</script>

<template>
  <AtlasView title="BGP" subtitle="Observed network paths and origin authorization." icon="route" :query="current" :loading="loading" :error="error" :synthetic="data?.synthetic" :release-id="data?.releaseId">
    <div v-if="data"><div class="bgp-controls"><label v-if="data.kind === 'ip' && data.bgp.origins.length">Origin <select aria-label="Select announcing origin" :value="selected" @change="choose"><option v-for="asn in data.bgp.origins" :key="asn" :value="asn">AS{{ asn }}</option></select></label><span v-else class="muted">{{ current }}</span><span class="muted">An AS adjacency does not establish a business relationship.</span></div><BgpGraph v-if="selected != null" :paths="data.bgp.paths" :relationships="data.bgp.relationships" :origin="selected" :identities="identities" :load-names="loadGraphNames" /><div v-else class="glass status-panel"><h2>No observed origin</h2><p>No current origin or route is evidenced for this address.</p></div><RpkiSnapshots :rows="data.bgp.rpki" :now="now" /><div v-if="data.bgp.tier1.length" class="glass detail-panel tier1-list"><h2>Derived network classes</h2><p v-for="network in data.bgp.tier1" :key="network.asn">AS{{ network.asn }} · {{ network.networkClass.replaceAll('_', ' ') }}</p></div></div>
  </AtlasView>
</template>
