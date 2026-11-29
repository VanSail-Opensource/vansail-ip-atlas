<script setup lang="ts">
defineProps<{ title: string; subtitle?: string; kicker: string; icon: string }>()
</script>
<template>
  <header class="page-intro">
    <div class="intro-copy">
      <p class="eyebrow intro-kicker"><AtlasIcon :name="icon" :size="16" />{{ kicker }}</p>
      <h1>{{ title }}</h1>
      <p v-if="subtitle" class="intro-subtitle">{{ subtitle }}</p>
    </div>
    <div v-if="$slots.default" class="intro-action"><slot /></div>
  </header>
</template>
