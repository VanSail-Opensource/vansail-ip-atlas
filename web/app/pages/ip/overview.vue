<script setup lang="ts">
const { overview: data, error, loading, current } = useAtlas()
const { data: live, loading: liveLoading, run } = useLiveAddress(current)
const facts = computed(() => data.value ? [
  ['Country', data.value.geo?.country ?? live.value?.identity.country, 'location'],
  ['Registration country', data.value.geo?.registrationCountry, 'globe'],
  ['Matched prefix', data.value.network?.prefix, 'route'],
  ['Usage', data.value.usage?.type && data.value.usage.type !== 'unknown' ? data.value.usage.type : live.value?.identity.usage ?? data.value.usage?.type, 'cube'],
] as const : [])
</script>

<template>
  <AtlasView title="IP details" subtitle="Location, allocation, and how the address is used." :query="current" :loading="loading" :error="error" :synthetic="data?.synthetic" :release-id="data?.releaseId">
    <section v-if="data" class="panel fact-panel">
      <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="crosshair" :size="19" /></span><div><h2>Address profile</h2><p>Atlas overview</p></div></header>
      <dl class="fact-list">
        <div v-for="[key, value, icon] in facts" :key="key">
          <dt><span class="fact-icon" aria-hidden="true"><AtlasIcon :name="icon" :size="18" /></span>{{ key }}</dt>
          <dd :class="{ mono: key === 'Matched prefix' }">{{ value ?? 'Unknown' }}</dd>
        </div>
      </dl>
    </section>
    <template #extra>
      <section v-if="current && !loading" class="panel enrichment-panel">
        <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="pulse" :size="19" /></span><div><h2>Live identity</h2><p>{{ live ? `${live.available} / ${live.total} responses` : 'Optional external lookups' }}</p></div><LiveSignalButton :loading="liveLoading" :attempted="Boolean(live)" @run="run" /></header>
        <div v-if="live && (live.identity.asn || live.identity.usage || live.identity.country)" class="enrichment-results">
          <NuxtLink v-if="live.identity.asn" class="plain-button" :to="`/ip/asn?q=${encodeURIComponent(current)}`" :prefetch="false"><AtlasIcon name="asn" :size="17" /> AS{{ live.identity.asn }} <span v-if="live.identity.organization">· {{ live.identity.organization }}</span></NuxtLink>
          <span v-if="!data && live.identity.usage" class="tag">{{ live.identity.usage }}</span><span v-if="!data && live.identity.country" class="tag">{{ live.identity.country }}</span>
        </div>
        <p v-else-if="live" class="section-note muted">{{ live.available ? 'No consistent identity was returned.' : 'No browser-readable signals were available.' }}</p>
        <p v-else class="section-note muted">Sends this IP to external providers. The atlas result remains independent.</p>
      </section>
    </template>
  </AtlasView>
</template>
