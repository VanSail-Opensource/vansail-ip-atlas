<script setup lang="ts">
import type { Environment } from '~/lib/browserEnvironment'
const env = useState<Environment | null>('network-browser-environment', () => null)
const loading = ref(false)
const failed = ref(false)
const emoji = ['😀', '🧑‍💻', '🛰️', '🫠', '🌐', '🏳️‍🌈', '🇭🇰']
const groups = computed(() => {
  const e = env.value
  return e ? [
    { icon: 'monitor', title: 'Browser & platform', items: [['Operating system', e.platform], ['Browser', e.browser], ['Primary language', e.language], ['Languages', e.languages], ['Viewport device', e.screen], ['Pixel ratio', e.pixelRatio], ['Color depth', e.colorDepth]] },
    { icon: 'location', title: 'Region & locale', items: [['Timezone', e.timezone], ['Offset', e.utcOffset], ['Locale', e.locale], ['Number format', e.numberSample], ['Date format', e.dateSample], ['Calendar', e.calendar], ['Numbering system', e.numberingSystem], ['Hour cycle', e.hourCycle]] },
    { icon: 'chip', title: 'Graphics & hardware', items: [['WebGL renderer', e.webgl], ['GPU vendor', e.gpuVendor], ['Logical cores', e.cores], ['Device memory', e.memory], ['Touch', e.touch], ['Color preference', e.colorScheme], ['Motion preference', e.reducedMotion]] },
  ] : []
})
async function read() {
  if (loading.value) return
  loading.value = true; failed.value = false
  try { env.value = await (await import('~/lib/browserEnvironment')).readEnvironment() }
  catch { failed.value = true }
  finally { loading.value = false }
}
onMounted(() => { if (!env.value) void read() })
</script>

<template>
  <div class="screen-stack">
    <PageIntro title="Browser environment" subtitle="What this browser exposes about your device and settings." kicker="LOCAL OBSERVATIONS" icon="monitor">
      <UButton type="button" class="atlas-button atlas-button--quiet" :disabled="loading" @click="read"><AtlasIcon name="refresh" :size="17" :class="{ spinning: loading }" /> Refresh</UButton>
    </PageIntro>
    <p v-if="!env" class="panel status-panel" role="status">{{ failed ? 'Browser settings could not be read.' : 'Reading browser settings…' }}</p>
    <template v-else>
      <section class="panel fingerprint-panel">
        <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="fingerprint" :size="20" /></span><div><h2>Fingerprint</h2><p>Local snapshot · never sent to a server</p></div></header>
        <div class="fingerprint-value"><code>{{ env.fingerprint ?? 'Unavailable' }}</code><CopyValue v-if="env.fingerprint" :value="env.fingerprint" label="Copy fingerprint" /></div>
      </section>
      <div class="environment-grid">
        <section v-for="group in groups" :key="group.title" class="panel environment-panel">
          <header class="panel-heading"><span class="panel-icon"><AtlasIcon :name="group.icon" :size="19" /></span><div><h2>{{ group.title }}</h2></div></header>
          <dl class="environment-facts"><div v-for="[key, value] in group.items" :key="key"><dt>{{ key }}</dt><dd>{{ value }}</dd></div></dl>
        </section>
        <section class="panel environment-panel">
          <header class="panel-heading"><span class="panel-icon"><AtlasIcon name="bracket" :size="19" /></span><div><h2>Fonts &amp; emoji</h2><p>{{ env.emojiStyle }}</p></div></header>
          <div class="emoji-preview" role="group" aria-label="Emoji rendering examples"><span v-for="character in emoji" :key="character">{{ character }}</span></div>
          <p class="font-label">Detected from a sample font list</p>
          <div v-if="env.fonts.length" class="chips font-chips"><span v-for="font in env.fonts" :key="font" class="tag">{{ font }}</span></div>
          <p v-else class="muted font-label">No sample fonts identified.</p>
        </section>
      </div>
    </template>
  </div>
</template>
