<script setup lang="ts">
const props = defineProps<{ score: number | null; display?: string }>()
const level = computed(() => props.score === null ? 'unknown' : props.score >= 60 ? 'high' : props.score >= 25 ? 'medium' : 'low')
const ticks = Array.from({ length: 27 }, (_, index) => {
  const angle = (Math.PI / 180) * (155 + index * (230 / 26))
  return [100 + 88 * Math.cos(angle), 100 + 88 * Math.sin(angle), 100 + 93 * Math.cos(angle), 100 + 93 * Math.sin(angle)]
})
</script>

<template>
  <div class="risk-dial" :data-risk="level">
    <svg viewBox="0 0 200 149" fill="none" role="presentation" aria-hidden="true">
      <path d="M30.21 132.54 A77 77 0 1 1 169.79 132.54" pathLength="100" class="dial-track" />
      <path v-if="score !== null" d="M30.21 132.54 A77 77 0 1 1 169.79 132.54" pathLength="100" class="dial-value" :stroke-dasharray="`${score > 0 ? Math.max(score, 1.25) : 0} 100`" />
      <path v-for="([x, y, x2, y2], index) in ticks" :key="index" :d="`M${x} ${y}L${x2} ${y2}`" class="dial-tick" :class="{ 'dial-tick--on': score !== null && index <= (score / 100) * 26 }" />
      <path d="M69 97h62M100 67v57" class="dial-cross" />
    </svg>
    <div class="dial-readout">
      <strong>{{ display ?? score ?? '—' }}</strong><span>/ 100</span>
    </div>
  </div>
</template>
