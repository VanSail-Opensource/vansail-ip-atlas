<script setup lang="ts">
const props = withDefaults(defineProps<{ title: string; subtitle: string; query: string; loading: boolean; error: string; synthetic?: boolean; releaseId?: string; icon?: string }>(), { icon: 'crosshair' })
const route = useRoute()
const path = computed(() => route.path.replace(/\/+$/, ''))
const tabs = [
  { label: 'Overview', route: 'overview', icon: 'crosshair' }, { label: 'Observed risk', route: 'quality', icon: 'shield' },
  { label: 'Class C', route: 'class-c', icon: 'overview' }, { label: 'BGP', route: 'bgp', icon: 'route' }, { label: 'ASN', route: 'asn', icon: 'asn' },
]
</script>
<template>
  <section class="view-page" :data-release-id="releaseId" :data-verified-query="releaseId ? query : undefined">
    <PageIntro :title="title" :subtitle="subtitle" kicker="ATLAS LOOKUP" :icon="icon">
      <span v-if="synthetic" class="demo-label tag">Synthetic preview</span>
      <div v-if="query" class="query-chip"><AtlasIcon name="crosshair" :size="16" /><code>{{ query }}</code><CopyValue :value="query" label="Copy lookup value" /></div>
    </PageIntro>
    <SearchInput :initial="props.query" compact />
    <nav v-if="query" class="view-nav" aria-label="Atlas views">
      <NuxtLink v-for="tab in tabs" :key="tab.route" :to="`/ip/${tab.route}?q=${encodeURIComponent(query)}`" :class="{ selected: path === '/ip/' + tab.route }" :aria-current="path === '/ip/' + tab.route ? 'page' : undefined" :prefetch="false"><AtlasIcon :name="tab.icon" :size="16" />{{ tab.label }}</NuxtLink>
    </nav>
    <p v-if="loading" class="status-panel panel" role="status">Opening the atlas…</p>
    <div v-else-if="error" class="status-panel panel" role="alert"><h2>Lookup unavailable</h2><p>{{ error }}</p></div>
    <slot v-else />
    <slot name="extra" />
  </section>
</template>
