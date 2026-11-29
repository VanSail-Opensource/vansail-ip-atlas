<script setup lang="ts">
import { egressMatch, type DnsResult, type RTCResult } from '~/lib/diagnostics'
import { ipLiteral } from '~/lib/browserRequests'
import type { PublicAddresses } from '~/lib/liveSignals'

const props = defineProps<{ addresses: PublicAddresses; rtc: RTCResult | null; dns: DnsResult | null; running: boolean }>()
const rtcOpen = ref(false), dnsOpen = ref(false), expected = ref('')
const dnsRows = computed(() => props.dns?.resolvers.slice(0, 16) ?? [])
const unexpectedResolvers = computed(() => {
  const list = expected.value.split(/[,\s]+/).filter(Boolean).map(ipLiteral)
  if (!list.length || list.includes(null) || !props.dns?.resolvers.length) return null
  return props.dns.resolvers.filter(resolver => !list.includes(resolver.ip)).length
})
const rtcPublic = computed(() => props.rtc?.addresses.filter(item => item.kind === 'srflx') ?? [])
const rtcHosts = computed(() => props.rtc?.addresses.filter(item => item.kind === 'host') ?? [])
const mismatches = computed(() => rtcPublic.value.filter(item => egressMatch(item.ip, props.addresses) === 'different'))
const rtcLabel = computed(() => {
  const result = props.rtc
  if (!result) return props.running ? 'Testing' : 'Not run'
  if (result.status === 'unavailable') return 'Unavailable'
  if (mismatches.value.length) return 'Different egress'
  if (rtcHosts.value.length) return 'Host IP visible'
  if (rtcPublic.value.some(item => egressMatch(item.ip, props.addresses) === 'match') && result.status === 'complete') return 'Egress matches'
  if (!rtcPublic.value.length && result.status === 'complete') return 'No public IP seen'
  return 'Inconclusive'
})
const dnsLabel = computed(() => !props.dns ? props.running ? 'Testing' : 'Not run'
  : !props.dns.resolvers.length ? 'Inconclusive'
    : unexpectedResolvers.value === 0 ? 'Resolvers match'
      : unexpectedResolvers.value ? `${unexpectedResolvers.value} unexpected` : `${props.dns.resolvers.length} seen`)
</script>
<template>
  <section class="panel privacy-panel">
    <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="shield" :size="19" /></span><div><h3>Privacy checks</h3><p>Browser exposure</p></div></header>
    <div class="privacy-rows">
      <div class="privacy-test">
        <button type="button" class="privacy-row" :aria-expanded="rtcOpen" @click="rtcOpen = !rtcOpen">
          <AtlasIcon name="radio" :size="18" /><span>WebRTC</span><span class="tag" :data-tone="mismatches.length || rtcHosts.length ? 'warning' : rtcLabel === 'Egress matches' ? 'positive' : 'neutral'">{{ rtcLabel }}</span><AtlasIcon name="down" :size="14" class="row-chevron" />
        </button>
        <div v-if="rtcOpen" class="privacy-detail">
          <p v-if="!rtc">Run the checks to gather ICE candidates.</p>
          <template v-else>
            <p v-if="rtc.masked">At least one local address was masked by the browser.</p>
            <ul v-if="rtc.addresses.length"><li v-for="row in rtc.addresses" :key="row.ip + row.kind"><code>{{ row.ip }}</code><span>{{ row.kind === 'host' ? 'Host' : 'STUN egress' }}</span></li></ul>
            <p v-else>No readable ICE address was returned.</p>
            <p v-if="rtc.status === 'partial'">The browser did not finish gathering before timeout.</p>
          </template>
        </div>
      </div>
      <div class="privacy-test">
        <button type="button" class="privacy-row" :aria-expanded="dnsOpen" @click="dnsOpen = !dnsOpen">
          <AtlasIcon name="dns" :size="18" /><span>DNS resolvers</span><span class="tag" :data-tone="unexpectedResolvers ? 'warning' : unexpectedResolvers === 0 ? 'positive' : 'neutral'">{{ dnsLabel }}</span><AtlasIcon name="down" :size="14" class="row-chevron" />
        </button>
        <div v-if="dnsOpen" class="privacy-detail">
          <p v-if="!dns">Run the checks to see which resolvers answered.</p>
          <template v-else>
            <ul v-if="dnsRows.length"><li v-for="row in dnsRows" :key="row.ip"><code>{{ row.ip }}</code><span>{{ [row.country, row.name || (row.asn ? 'AS' + row.asn : '')].filter(Boolean).join(' · ') }}</span></li></ul>
            <p v-else>No resolver was returned by the available probes.</p>
            <label v-if="dnsRows.length" class="resolver-compare">Expected resolver IPs <input v-model="expected" placeholder="Optional, separated by commas" autocomplete="off" spellcheck="false"></label>
            <p>A different resolver is only a leak if it bypasses the DNS routing you intended.</p>
          </template>
        </div>
      </div>
    </div>
    <div class="privacy-foot"><AtlasIcon name="info" :size="15" /><span>Checks run from this browser.</span></div>
  </section>
</template>
