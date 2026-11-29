<script setup lang="ts">
defineProps<{ asn?: boolean }>()
const { addresses } = useConnectivity()
const publicIP = computed(() => addresses.value[4] || addresses.value[6])
</script>
<template>
  <div class="screen-stack">
    <PageIntro :title="asn ? 'ASN explorer' : 'IP details'" :subtitle="asn ? 'Search an autonomous system or its announcing IP.' : 'Open a detailed view of an IPv4 or IPv6 address.'" :icon="asn ? 'asn' : 'crosshair'" kicker="ATLAS LOOKUP" />
    <section class="panel lookup-landing">
      <header class="panel-heading"><span class="panel-icon"><AtlasIcon :name="asn ? 'asn' : 'search'" :size="19" /></span><div><h2>{{ asn ? 'Find a network' : 'Find an address' }}</h2></div></header>
      <SearchInput :ip-route="asn ? 'asn' : 'overview'" />
      <NuxtLink v-if="publicIP" :to="`/ip/${asn ? 'asn' : 'overview'}?q=${encodeURIComponent(publicIP)}`" class="plain-button" :prefetch="false"><AtlasIcon name="crosshair" :size="16" /> Use my IP</NuxtLink>
      <NuxtLink v-else to="/ip" class="text-link" :prefetch="false">Detect my IP on Overview</NuxtLink>
    </section>
  </div>
</template>
