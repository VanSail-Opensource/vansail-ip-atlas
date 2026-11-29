<script setup lang="ts">
import type { Probe } from '~/lib/diagnostics'
import { egressMatch, type PublicAddresses } from '~/lib/publicAddress'

type Row = Pick<Probe, 'name' | 'host' | 'url'> & Partial<Probe>
const props = defineProps<{ rows: Row[]; variant: 'path' | 'cloud' | 'edge'; addresses?: PublicAddresses; running?: boolean }>()
const hasResult = computed(() => props.rows.some(row => Boolean(row.status)))
const state = (row: Row) => !row.status ? (props.running ? 'Testing' : 'Not run')
  : row.status === 'unavailable' ? 'Unavailable'
    : row.status === 'no-node' ? 'Node hidden'
      : props.variant === 'path' ? ({ match: 'Match', different: 'Different', unknown: 'No baseline' })[egressMatch(row.ip ?? null, props.addresses ?? { 4: null, 6: null })] : 'Observed'
const tone = (row: Row) => state(row) === 'Different' ? 'warning' : state(row) === 'Match' || state(row) === 'Observed' ? 'positive' : 'neutral'
</script>

<template>
  <div class="table-wrap">
    <table class="probe-table">
      <caption class="sr-only">{{ variant === 'path' ? 'Split routing and browser latency' : 'Content delivery network probes' }}</caption>
      <thead><tr><th scope="col">Destination</th><th v-if="variant !== 'path'" scope="col">Edge node</th><th v-if="variant !== 'edge'" class="table-ip" scope="col">Egress IP</th><th scope="col" class="table-latency">Latency</th><th scope="col" class="table-state">{{ variant === 'path' ? 'Route' : 'Status' }}</th></tr></thead>
      <tbody>
        <tr v-for="row in rows" :key="row.url">
          <th scope="row"><span class="probe-name"><span class="probe-icon"><AtlasIcon :name="row.url.startsWith('/') ? 'crosshair' : variant === 'edge' ? 'cube' : 'globe'" :size="15" /></span><span>{{ row.name }}</span></span><small v-if="variant !== 'path'" class="probe-host">{{ row.host }}</small><small v-if="row.ip" class="mono probe-egress-mobile">{{ row.ip }}</small></th>
          <td v-if="variant !== 'path'" class="mono edge-code">{{ row.node ?? '—' }}</td>
          <td v-if="variant !== 'edge'" class="table-ip mono">{{ row.ip ?? '—' }}</td>
          <td class="table-latency mono"><template v-if="row.ms != null">{{ row.ms }} <small>ms</small></template><span v-else class="muted">—</span></td>
          <td class="table-state"><span class="tag" :data-tone="tone(row)">{{ state(row) }}</span></td>
        </tr>
      </tbody>
    </table>
    <p v-if="hasResult" class="table-note"><AtlasIcon name="info" :size="14" />{{ variant === 'path' ? 'Compared with the detected IP of the same version. Time includes the browser request.' : 'Unavailable means the browser could not read a response. An edge can reply without publishing its node.' }}</p>
  </div>
</template>
