<script setup lang="ts">
import { factLabel } from '~/lib/viewLabels'
const { data, error, loading, current, prefixBusy, loadPrefixes } = useAtlas()
const { data: live, loading: liveLoading, run } = useLiveAddress(current)
const offsets = ref<Record<number, number>>({})
watch(current, () => { offsets.value = {} })
async function page(asn: number, cursor: number) { if (await loadPrefixes(asn, cursor)) offsets.value = { ...offsets.value, [asn]: cursor } }
const identity = computed(() => live.value?.identity)
const canSupplement = computed(() => current.value && !current.value.startsWith('AS'))
const liveOnly = computed(() => identity.value?.asn && !data.value?.asns.some(row => row.asn === identity.value?.asn))
</script>

<template>
  <AtlasView title="ASN explorer" subtitle="Network operators, observed ASN risk, and prefixes." :query="current" :loading="loading" :error="error" :synthetic="data?.synthetic" :release-id="data?.releaseId" icon="asn">
    <p v-if="data && !data.asns.length" class="panel status-panel">No origin is evidenced for this query.</p>
    <div v-else-if="data" class="asn-list">
      <article v-for="asn in data.asns" :key="asn.asn" class="panel asn-card">
        <header class="panel-heading asn-heading">
          <span class="panel-icon"><AtlasIcon name="asn" :size="20" /></span>
          <div><p class="eyebrow mono">AS{{ asn.asn }}</p><h2>{{ asn.name || asn.organization || (identity?.asn === asn.asn ? identity.organization : null) || 'Network name unknown' }}</h2></div>
          <NuxtLink :to="`/ip/bgp?q=AS${asn.asn}`" class="plain-button" :prefetch="false"><AtlasIcon name="route" :size="16" /> Observed routes</NuxtLink>
        </header>
        <dl class="platform-facts asn-facts">
          <div><dt>Organization</dt><dd>{{ asn.organization || (identity?.asn === asn.asn ? identity.organization : null) || 'Unknown' }}</dd></div>
          <div><dt>Registration</dt><dd>{{ asn.country ?? 'Unknown' }}</dd></div>
          <div><dt>Observed ASN risk</dt><dd><span class="tag" :data-tone="asn.riskBand === 'medium' || asn.riskBand === 'high' ? 'warning' : 'neutral'">{{ asn.risk == null ? 'Unknown' : `${factLabel(asn.riskBand)} · ${Math.round(asn.risk * 100)} / 100` }}</span></dd></div>
          <div><dt>Customer cone</dt><dd>{{ asn.customerCone ?? 'Unknown' }}</dd></div>
          <div><dt>Transit degree</dt><dd>{{ asn.transitDegree ?? 'Unknown' }}</dd></div>
          <div><dt>Confidence</dt><dd>{{ factLabel(asn.confidence) }}</dd></div>
        </dl>
        <div class="prefix-section">
          <h3><AtlasIcon name="list" :size="17" /> Prefixes</h3>
          <ul v-if="asn.prefixes.length" class="prefix-list"><li v-for="prefix in asn.prefixes" :key="prefix" class="mono">{{ prefix }}</li></ul><p v-else class="muted">No current prefix listing.</p>
          <div v-if="asn.prefixCursor != null || offsets[asn.asn]" class="prefix-pagination"><button v-if="offsets[asn.asn]" type="button" class="plain-button" :disabled="prefixBusy" @click="page(asn.asn, 0)">First page</button><button v-if="asn.prefixCursor != null" type="button" class="plain-button" :disabled="prefixBusy" @click="page(asn.asn, asn.prefixCursor)">Next page</button></div>
        </div>
      </article>
    </div>
    <template #extra>
      <section v-if="canSupplement && !loading" class="panel enrichment-panel">
        <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="pulse" :size="19" /></span><div><h2>Live network identity</h2><p>{{ live ? `${live.available} / ${live.total} responses` : 'Optional external lookups' }}</p></div><LiveSignalButton :loading="liveLoading" :attempted="Boolean(live)" @run="run" /></header>
        <div v-if="liveOnly" class="enrichment-results"><NuxtLink :to="`/ip/asn?q=AS${identity?.asn}`" class="plain-button" :prefetch="false"><AtlasIcon name="asn" :size="16" /> AS{{ identity?.asn }} <span v-if="identity?.organization">· {{ identity.organization }}</span></NuxtLink></div>
        <p class="section-note muted">{{ live && !identity?.asn ? 'No consistent live ASN was returned.' : 'Per-IP signals can identify a network. They do not establish ASN-wide risk.' }}</p>
      </section>
    </template>
  </AtlasView>
</template>
