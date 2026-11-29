<script setup lang="ts">
import type { Probe } from '~/lib/diagnostics'
const cloud = useState<Probe[]>('network-cdn-cloud', () => [])
const edge = useState<Probe[]>('network-cdn-edge', () => [])
const running = ref(false)
const error = ref(false)
const selected = ref<'cloud' | 'edge'>('cloud')
const local = computed(() => cloud.value[0])
const fields = [
  ['ip', 'Client IP'], ['loc', 'Country code'], ['h', 'Host'], ['http', 'HTTP'], ['tls', 'TLS'], ['kex', 'Key exchange'],
  ['warp', 'WARP'], ['gateway', 'Gateway'], ['sni', 'SNI'], ['rbi', 'Isolation'], ['visit_scheme', 'Scheme'], ['fl', 'Trace ID'],
] as const
async function run(refresh = false) {
  if (running.value) return
  running.value = true; error.value = false
  try {
    const { traceTargets, traceProbe, otherCDNs } = await import('~/lib/diagnostics')
    await Promise.all([
      Promise.all(traceTargets.map(target => traceProbe(target, refresh))).then(rows => { cloud.value = rows }),
      otherCDNs(refresh).then(rows => { edge.value = rows }),
    ])
  } catch { error.value = true } finally { running.value = false }
}
onMounted(() => { if (!cloud.value.length || !edge.value.length) void run() })
</script>

<template>
  <div class="screen-stack">
    <PageIntro title="CDN nodes" subtitle="See which edge servers answer from this browser." kicker="EDGE TELEMETRY" icon="cloud">
      <UButton type="button" class="atlas-button atlas-button--accent" :disabled="running" @click="run(true)"><AtlasIcon name="refresh" :size="17" :class="{ spinning: running }" /> {{ running ? 'Probing edges' : 'Refresh probes' }}</UButton>
    </PageIntro>
    <div class="segmented" role="group" aria-label="CDN category">
      <button type="button" :aria-pressed="selected === 'cloud'" @click="selected = 'cloud'"><AtlasIcon name="cloud" :size="17" /> Cloudflare</button>
      <button type="button" :aria-pressed="selected === 'edge'" @click="selected = 'edge'"><AtlasIcon name="cube" :size="17" /> Other CDNs</button>
    </div>
    <p v-if="error" class="status-panel panel" role="status">CDN probes did not complete. You can retry.</p>
    <template v-if="selected === 'cloud'">
      <section class="panel trace-panel" aria-labelledby="trace-heading">
        <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="pulse" :size="19" /></span><div><h2 id="trace-heading">Atlas edge</h2><p class="mono">/cdn-cgi/trace</p></div><span class="tag trace-badge" :data-tone="local?.node ? 'positive' : 'neutral'">{{ local?.node ? 'COLO ' + local.node : running ? 'Testing' : 'Unavailable' }}</span></header>
        <dl v-if="local?.trace" class="platform-facts"><div v-for="[key, title] in fields.filter(([key]) => local?.trace?.[key])" :key="key"><dt>{{ title }}</dt><dd class="mono">{{ local.trace[key] }}</dd></div></dl>
        <p v-else class="trace-empty muted">{{ running ? 'Reading this site’s Cloudflare trace…' : 'This origin did not expose a readable Cloudflare trace.' }}</p>
      </section>
      <section class="panel" aria-labelledby="cf-targets">
        <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="globe" :size="19" /></span><div><h2 id="cf-targets">Cloudflare destinations</h2><p>Independent traces</p></div></header>
        <ProbeTable v-if="cloud.length" :rows="cloud.slice(1)" variant="cloud" :running="running" />
        <p v-else class="trace-empty muted">{{ running ? 'Probing destinations…' : 'No observations yet.' }}</p>
      </section>
    </template>
    <section v-else class="panel" aria-labelledby="other-targets">
      <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="cube" :size="19" /></span><div><h2 id="other-targets">Other CDN networks</h2><p>Edge identifiers from public response headers</p></div></header>
      <ProbeTable v-if="edge.length" :rows="edge" variant="edge" :running="running" />
      <p v-else class="trace-empty muted">{{ running ? 'Probing destinations…' : 'No observations yet.' }}</p>
    </section>
  </div>
</template>
