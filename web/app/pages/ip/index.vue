<script setup lang="ts">
import { motion } from 'motion-v'
import { resolve } from '~/lib/query'
import { riskDisplay } from '~/lib/viewLabels'
const route = useRoute()
const { addresses, risk, detecting, detected, checks, checking, checkedAt, detect, runChecks } = useConnectivity()
const versions = [4, 6] as const
const selectedFamily = ref<4 | 6 | null>(null)
const family = computed(() => selectedFamily.value ?? (addresses.value[6] && !addresses.value[4] ? 6 : 4))
const current = computed(() => addresses.value[family.value])
const currentRisk = computed(() => risk.value[family.value])
const score = computed(() => {
  const { atlas, live } = currentRisk.value ?? {}
  return atlas || live?.score != null ? Math.max(atlas?.score ?? 0, live?.score ?? 0) : null
})
const shownScore = computed(() => score.value === 0 && currentRisk.value?.atlas?.confidence !== 'unrated' && currentRisk.value?.atlas
  ? riskDisplay(currentRisk.value.atlas) : undefined)
const status = computed(() => score.value === null ? (detecting.value ? 'Reading signals' : 'Not assessed')
  : score.value >= 60 ? 'Elevated signals' : score.value >= 25 ? 'Moderate signals' : score.value > 0 ? 'Low signals' : 'No positive score')
const riskLink = computed(() => current.value ? '/ip/quality?q=' + encodeURIComponent(current.value) : '')
const placeholderPaths = [
  { name: 'Atlas edge', host: 'This site', url: '/cdn-cgi/trace' },
  { name: 'Cloudflare', host: 'www.cloudflare.com', url: 'https://www.cloudflare.com/cdn-cgi/trace' },
  { name: 'ChatGPT', host: 'www.chatgpt.com', url: 'https://www.chatgpt.com/cdn-cgi/trace' },
  { name: 'NodeSeek', host: 'www.nodeseek.com', url: 'https://www.nodeseek.com/cdn-cgi/trace' },
]
const pathRows = computed(() => checks.value.paths.length ? checks.value.paths : placeholderPaths)
const lastCheck = computed(() => checkedAt.value ? new Date(checkedAt.value).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : '')
let ready = false
function applyQuery() {
  const state = resolve('/ip', window.location.search.slice(1))
  if (state.state === 'redirect') void navigateTo(`${state.route}?${state.query}`, { replace: true })
  else if (state.state === 'hero') void detect()
}
onNuxtReady(() => { ready = true; applyQuery() })
watch(() => route.fullPath, () => { if (ready && route.path.replace(/\/$/, '') === '/ip') applyQuery() })
</script>

<template>
  <div class="dashboard">
    <PageIntro title="Network overview" subtitle="Your public IP, risk signals, and route exposure." kicker="NETWORK INTELLIGENCE" icon="radar">
      <button type="button" class="atlas-button atlas-button--quiet" aria-label="Refresh IP" title="Refresh IP" :disabled="detecting" @click="detect(true)"><AtlasIcon name="refresh" :size="17" :class="{ spinning: detecting }" /> <span>Refresh IP</span></button>
    </PageIntro>

    <motion.div class="hero-inner dashboard-lead" :initial="false" :animate="{ opacity: 1, y: 0 }">
      <section class="panel identity-panel" aria-labelledby="public-ip-title">
        <RadarArt />
        <div class="identity-content">
          <header class="panel-heading identity-heading">
            <span class="panel-icon"><AtlasIcon name="globe" :size="19" /></span>
            <div><h2 id="public-ip-title">Public identity</h2><p>Browser egress</p></div>
          </header>
          <div class="identity-value">
            <span class="eyebrow identity-label"><span class="tiny-dot" :class="{ 'dot-muted': !current }" /> PUBLIC IPv{{ family }}</span>
            <div class="value-line">
              <strong class="primary-ip mono" :class="{ 'is-v6': current?.includes(':'), 'ip-fallback': !current }" aria-live="polite">{{ current || (detecting || !detected ? 'Detecting…' : 'Not detected') }}</strong>
              <CopyValue v-if="current" :value="current" label="Copy public IP" />
            </div>
          </div>
          <div class="family-row" role="group" aria-label="Public IP versions">
            <button v-for="version in versions" :key="version" type="button" class="family-pill" :aria-pressed="family === version" @click="selectedFamily = version">
              <span class="tiny-dot" :class="{ 'dot-muted': !addresses[version] }" /><strong>IPv{{ version }}</strong><span>{{ addresses[version] ? 'Detected' : detected ? 'Not detected' : 'Pending' }}</span>
            </button>
          </div>
        </div>
        <div class="identity-search"><SearchInput /></div>
      </section>

      <section class="panel risk-panel" aria-labelledby="risk-mark-title">
        <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="shield" :size="19" /></span><div><h2 id="risk-mark-title">IP risk mark</h2><p>IPv{{ family }} · strongest signal</p></div><NuxtLink v-if="riskLink" :to="riskLink" class="atlas-icon-button risk-link" aria-label="Open risk details" title="Open risk details" :prefetch="false"><AtlasIcon name="chevron" :size="18" /></NuxtLink></header>
        <div class="risk-core"><RiskDial :score="score" :display="shownScore" /><div class="risk-summary"><span class="tag" :data-tone="score !== null && score >= 25 ? 'warning' : 'neutral'">{{ status }}</span><span class="risk-coverage">{{ currentRisk?.live?.available ?? 0 }} / {{ currentRisk?.live?.total ?? 9 }} live sources</span></div></div>
        <div class="risk-panel-footer"><AtlasIcon name="info" :size="14" /> An evidence index, not a safety rating.</div>
      </section>
    </motion.div>

    <section class="diagnostics" aria-labelledby="checks-title">
      <header class="section-intro">
        <div><p class="eyebrow"><AtlasIcon name="pulse" :size="15" /> CONNECTION DIAGNOSTICS</p><h2 id="checks-title">Check your connection</h2></div>
        <div class="check-controls"><span v-if="lastCheck" class="muted last-check">Last run {{ lastCheck }}</span><UButton type="button" class="atlas-button atlas-button--accent" :disabled="checking" @click="runChecks"><AtlasIcon :name="checking ? 'refresh' : 'scan'" :size="17" :class="{ spinning: checking }" /> {{ checking ? 'Running checks' : checks.hasRun ? 'Run again' : 'Run checks' }}</UButton></div>
      </header>
      <div class="diagnostics-grid">
        <PrivacyChecks :addresses="addresses" :rtc="checks.rtc" :dns="checks.dns" :running="checking" />
        <section class="panel paths-panel">
          <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="route" :size="19" /></span><div><h3>Split routing &amp; latency</h3><p>Selected destinations</p></div></header>
          <ProbeTable :rows="pathRows" :addresses="addresses" variant="path" :running="checking" />
        </section>
      </div>
      <p class="network-note"><AtlasIcon name="info" :size="15" /> IP detection and live signals contact external services from your browser. Connection checks are started manually.</p>
    </section>
  </div>
</template>
