<script setup lang="ts">
const props = defineProps<{ value: string; label?: string }>()
const state = ref<'idle' | 'copied' | 'failed'>('idle')
let reset: ReturnType<typeof setTimeout> | undefined
async function copy() {
  try { await navigator.clipboard.writeText(props.value); state.value = 'copied' }
  catch { state.value = 'failed' }
  if (reset) clearTimeout(reset)
  reset = setTimeout(() => { state.value = 'idle' }, 1_800)
}
onBeforeUnmount(() => { if (reset) clearTimeout(reset) })
</script>
<template>
  <button type="button" class="atlas-icon-button copy-action" :aria-label="label || 'Copy value'" :title="state === 'copied' ? 'Copied' : label || 'Copy value'" @click="copy">
    <AtlasIcon :name="state === 'copied' ? 'check' : 'copy'" :size="16" />
  </button>
  <span class="sr-only" aria-live="polite">{{ state === 'copied' ? 'Copied to clipboard' : state === 'failed' ? 'Clipboard unavailable' : '' }}</span>
</template>
