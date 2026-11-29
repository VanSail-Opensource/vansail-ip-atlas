<script setup lang="ts">
import { parseInput } from '~/lib/query'
const props = defineProps<{ initial?: string; compact?: boolean; ipRoute?: 'overview' | 'asn' }>()
const inputID = useId()
const text = ref(props.initial ?? '')
const error = ref('')
watch(() => props.initial, value => { text.value = value ?? ''; error.value = '' })
async function submit() {
  error.value = ''
  try {
    const input = parseInput(text.value)
    // Start the new lookup at its heading, even when its route bundle takes
    // time to arrive. Don't render the new workspace at the previous scroll.
    window.scrollTo({ top: 0, left: 0, behavior: 'instant' })
    await navigateTo(`/ip/${input.kind === 'asn' ? 'asn' : props.ipRoute ?? 'overview'}?q=${encodeURIComponent(input.canonical)}`)
  } catch { error.value = 'Enter a valid IP address or public ASN.' }
}
</script>

<template>
  <form class="search-form" :class="{ compact }" @submit.prevent="submit">
    <div class="edge-glow search-surface" :class="{ 'has-error': error }">
      <span class="edge-accent" aria-hidden="true" />
      <AtlasIcon name="search" :size="19" class="search-icon" />
      <label class="sr-only" :for="inputID">IP address or ASN</label>
      <input :id="inputID" v-model="text" class="query-input" placeholder="Search an IP or ASN…" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="128" :aria-invalid="Boolean(error)" :aria-describedby="error ? inputID + '-error' : undefined">
      <button type="submit" aria-label="Look up address" class="atlas-button atlas-button--accent search-submit">Look up</button>
    </div>
    <p v-if="error" :id="inputID + '-error'" class="inline-error" role="alert">{{ error }}</p>
  </form>
</template>
