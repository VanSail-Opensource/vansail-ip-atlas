<script setup lang="ts">
import { factLabel, riskDisplay } from '~/lib/viewLabels'
const { quality: data, error, loading, current } = useAtlas()
const { data: live, loading: liveLoading, run } = useLiveAddress(current)
const risk = computed(() => data.value?.observedRisk)
const supported = computed(() => Boolean(risk.value && risk.value.confidence !== 'unrated'))
const labels = { exact: 'Exact IP', prefix: 'Prefix', asn: 'ASN context', neighbors: '/24 neighbors' }
const layers = computed(() => risk.value ? (Object.keys(labels) as (keyof typeof labels)[])
  .filter(layer => risk.value?.coverage.layers[layer] !== 'not_applicable')
  .map(layer => ({ name: labels[layer], points: ((risk.value?.layers[layer] ?? 0) * 100).toFixed(2) })) : [])
const displayedScore = computed(() => riskDisplay(risk.value))
</script>

<template>
  <AtlasView title="Observed risk" subtitle="Positive evidence and the coverage behind it." :query="current" :loading="loading" :error="error" :synthetic="data?.synthetic" :release-id="data?.releaseId" icon="shield">
    <div v-if="data" class="quality-layout">
      <section class="panel quality-panel edge-glow" :class="{ 'unrated-panel': !supported }">
        <span class="edge-accent" aria-hidden="true" />
        <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="shield" :size="19" /></span><div><h2>{{ supported ? 'Observed risk score' : 'No scored observations' }}</h2><p>Verified atlas</p></div></header>
        <div class="quality-score score-value"><b data-testid="observed-risk-value">{{ displayedScore }}</b><span> / 100</span></div>
        <div class="chips quality-badges"><span class="tag" data-testid="risk-confidence">{{ factLabel(risk?.confidence) }} confidence</span><span class="tag" data-testid="risk-coverage">{{ factLabel(risk?.coverage.status) }} coverage</span></div>
        <p class="section-note muted">Zero does not establish that an address is safe.</p>
      </section>
      <div class="quality-detail">
        <section class="panel detail-panel"><h2>Observed reasons</h2><div v-if="risk?.reasons.length" class="chips"><span v-for="flag in risk.reasons" :key="flag" class="reason-chip">{{ flag.replaceAll('_', ' ') }}</span></div><p v-else>No positive reason is recorded.</p><p class="muted">Network classifications alone are not evidence of abuse.</p></section>
        <section class="panel detail-panel"><h2>Risk contributions</h2><dl class="layer-list"><div v-for="layer in layers" :key="layer.name"><dt>{{ layer.name }}</dt><dd>{{ layer.points }} points</dd></div></dl></section>
      </div>
    </div>
    <template #extra>
      <section v-if="current && !loading" class="panel enrichment-panel">
        <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="pulse" :size="19" /></span><div><h2>Live risk signals</h2><p>{{ live ? `${live.rated} rated · ${live.available} / ${live.total} responses` : 'Optional external lookups' }}</p></div><LiveSignalButton :loading="liveLoading" :attempted="Boolean(live)" @run="run" /></header>
        <div v-if="live && live.score !== null" class="enrichment-results"><strong class="mono">{{ live.score }} / 100</strong><span v-for="flag in live.reasons" :key="flag" class="tag" data-tone="warning">{{ factLabel(flag) }}</span></div>
        <p class="section-note muted">{{ !live ? 'Sends this IP to external providers. It never changes the verified atlas score.' : live.score === null ? 'No live provider returned readable risk evidence.' : 'The strongest returned score or positive flag. Not a probability or safety rating.' }}</p>
      </section>
    </template>
  </AtlasView>
</template>
