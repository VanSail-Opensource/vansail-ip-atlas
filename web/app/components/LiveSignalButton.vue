<script setup lang="ts">
defineProps<{ loading: boolean; attempted: boolean }>()
defineEmits<{ run: [] }>()
</script>
<template>
  <UButton type="button" class="atlas-button atlas-button--quiet" :disabled="loading" @click="$emit('run')"><AtlasIcon :name="loading ? 'refresh' : 'pulse'" :size="16" :class="{ spinning: loading }" /> {{ loading ? 'Reading signals' : attempted ? 'Refresh live signals' : 'Check live signals' }}</UButton>
</template>
