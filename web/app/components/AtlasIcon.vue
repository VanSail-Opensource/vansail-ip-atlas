<script setup lang="ts">
const props = withDefaults(defineProps<{ name: string; size?: number }>(), { size: 20 })
const icons: Record<string, string> = {
  compass: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20Z M16 8l-2.5 5.5L8 16l2.5-5.5L16 8Z',
  overview: 'M3 3h7v7H3z M14 3h7v7h-7z M14 14h7v7h-7z M3 14h7v7H3z',
  asn: 'M12 3a2.4 2.4 0 1 0 0 4.8A2.4 2.4 0 0 0 12 3ZM5 17a2.4 2.4 0 1 0 0 4.8A2.4 2.4 0 0 0 5 17Zm14 0a2.4 2.4 0 1 0 0 4.8 2.4 2.4 0 0 0 0-4.8ZM12 8v5m-7 4v-4h14v4',
  cloud: 'M20 16.2A4 4 0 0 0 18 9h-1a6 6 0 0 0-11.7 2.1 3.8 3.8 0 0 0 .5 7.6h11.9 M11 21l2-4m2 4 2-4',
  monitor: 'M3 4h18v13H3z M8 21h8m-4-4v4m-4-9 2-2 2 2 3-3',
  crosshair: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8Zm0-6v4m0 12v4M2 12h4m12 0h4',
  globe: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20ZM2 12h20M12 2a15 15 0 0 1 0 20 15 15 0 0 1 0-20Z',
  search: 'M10.8 18.1a7.3 7.3 0 1 0 0-14.6 7.3 7.3 0 0 0 0 14.6Zm5.2-2.1 4.2 4.2',
  shield: 'M12 22s7-3.5 7-10V5l-7-3-7 3v7c0 6.5 7 10 7 10Z M9 12l2 2 4-4',
  radar: 'M12 22a10 10 0 1 1 6.6-17.5 M12 18a6 6 0 1 1 3.9-10.5 M12 22a10 10 0 0 0 9.7-12.4 M12 18a6 6 0 0 0 5.7-7.9 M12 12 21 3 M12 12h.01',
  radio: 'M12 12h.01 M8.5 15.5a5 5 0 0 1 0-7m7 0a5 5 0 0 1 0 7M5 19A10 10 0 0 1 5 5m14 0a10 10 0 0 1 0 14',
  dns: 'M4 4h16v6H4z M4 14h16v6H4z M8 7h.01M8 17h.01M15 7h2m-2 10h2',
  route: 'M6 3a2 2 0 1 0 0 4 2 2 0 0 0 0-4Zm12 14a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM6 7v6a6 6 0 0 0 6 6h4M18 4v7a2 2 0 0 1-2 2h-3m2-2-2 2 2 2',
  clock: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20Zm0-15v5l4 2',
  refresh: 'M20 7v5h-5M4 17v-5h5M20 12a8 8 0 0 0-13.9-5.4L4 9m0 3a8 8 0 0 0 13.9 5.4L20 15',
  sun: 'M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19m0-14-1.5 1.5m-11 11L5 19',
  moon: 'M20.9 13.3A8.5 8.5 0 0 1 10.7 3.1 9 9 0 1 0 20.9 13.3Z',
  copy: 'M8 8h12v12H8z M16 4H4v12',
  check: 'm5 12 4 4L19 6',
  chevron: 'm9 18 6-6-6-6',
  down: 'm6 9 6 6 6-6',
  scan: 'M8 3H3v5m13-5h5v5M3 16v5h5m13-5v5h-5M3 12h18',
  pulse: 'M2 12h5l3-7 4 14 3-7h5',
  bolt: 'm13 2-9 12h7l-1 8 10-12h-8z',
  location: 'M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0ZM12 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z',
  chip: 'M6 6h12v12H6z M9 9h6v6H9z M9 3v3m6-3v3M9 18v3m6-3v3M3 9h3m-3 6h3m12-6h3m-3 6h3',
  fingerprint: 'M3 12a9 9 0 0 1 18 0v1M6 16v-4a6 6 0 0 1 12 0v6m-9-2v-4a3 3 0 1 1 6 0v7m-9 1 1-2m5-5v4a7 7 0 0 1-2 5',
  info: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20ZM12 11v5m0-8h.01',
  link: 'M10 13a3 3 0 0 0 4 .1l4-4a3 3 0 0 0-4.2-4.2L11 7.6m2 3.4a3 3 0 0 0-4-.1l-4 4a3 3 0 0 0 4.2 4.2l2.8-2.7',
  list: 'M9 6h12M9 12h12M9 18h12M3 6h.01M3 12h.01M3 18h.01',
  cube: 'm12 3 9 5v8l-9 5-9-5V8l9-5Zm0 10 9-5m-9 5L3 8m9 5v8',
  bracket: 'M9 5H5v14h4m6-14h4v14h-4',
  terminal: 'm5 7 5 5-5 5m8 0h6',
  external: 'M13 5h6v6m0-6-9 9m8-1v6H5V6h6',
}
const path = computed(() => icons[props.name] ?? icons.info)
</script>

<template>
  <svg :width="size" :height="size" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path :d="path" /></svg>
</template>
