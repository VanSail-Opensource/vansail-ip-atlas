<script setup lang="ts">
import { parseInput } from '~/lib/query'
const mode = useColorMode()
const route = useRoute()
const path = computed(() => route.path.replace(/\/+$/, '') || '/')
const lastQuery = useState<string>('atlas-last-query', () => '')
const { addresses } = useConnectivity()
const activeInput = computed(() => {
  try { return parseInput(typeof route.query.q === 'string' ? route.query.q : lastQuery.value) }
  catch { return null }
})
const ipQuery = computed(() => activeInput.value?.kind === 'ip' ? activeInput.value.canonical : addresses.value[4] || addresses.value[6])
const asnQuery = computed(() => activeInput.value?.canonical || ipQuery.value)
const href = (screen: string, q: string | null | undefined, empty: string) => q ? `${screen}?q=${encodeURIComponent(q)}` : empty
const links = computed(() => [
  { label: 'Overview', short: 'Overview', icon: 'overview', to: '/ip', active: path.value === '/ip' || path.value === '/' },
  { label: 'ASN explorer', short: 'ASN', icon: 'asn', to: href('/ip/asn', asnQuery.value, '/asn'), active: ['/asn', '/ip/asn'].includes(path.value) },
  { label: 'CDN nodes', short: 'CDN', icon: 'cloud', to: '/cdn', active: path.value === '/cdn' },
  { label: 'Environment', short: 'Browser', icon: 'monitor', to: '/environment', active: path.value === '/environment' },
  { label: 'IP details', short: 'Details', icon: 'crosshair', to: href('/ip/overview', ipQuery.value, '/details'), active: path.value === '/details' || ['/ip/overview', '/ip/quality', '/ip/bgp', '/ip/class-c'].includes(path.value) },
])
const active = computed(() => links.value.find(link => link.active) ?? links.value[0]!)
function toggleTheme() { mode.preference = mode.value === 'light' ? 'dark' : 'light' }
</script>

<template>
  <UApp>
    <div class="atlas-shell">
      <a class="skip" href="#main">Skip to content</a>
      <aside class="sidebar">
        <NuxtLink to="/ip" class="brand" aria-label="VanSail IP Atlas home" :prefetch="false">
          <span class="brand-mark"><AtlasMark /></span>
          <span class="brand-type"><strong>IP Atlas</strong><span>BY VANSAIL</span></span>
        </NuxtLink>
        <p class="sidebar-label">WORKSPACE</p>
        <nav class="primary-nav" aria-label="Workspace">
          <NuxtLink v-for="link in links" :key="link.icon" :to="link.to" :class="{ active: link.active }" :aria-current="link.active ? 'page' : undefined" :prefetch="false">
            <AtlasIcon :name="link.icon" :size="19" /><span>{{ link.label }}</span>
          </NuxtLink>
        </nav>
        <div class="sidebar-bottom">
          <div class="engine-card"><span class="engine-icon"><AtlasIcon name="pulse" :size="17" /></span><div><strong>Browser session</strong><span>Local workspace</span></div></div>
          <div class="sidebar-caption"><span class="tiny-dot" /> NETWORK INTELLIGENCE</div>
        </div>
      </aside>

      <div class="atlas-body">
        <header class="topbar">
          <NuxtLink to="/ip" class="brand mobile-brand" aria-label="VanSail IP Atlas home" :prefetch="false">
            <span class="brand-mark"><AtlasMark /></span><strong>IP Atlas</strong>
          </NuxtLink>
          <div class="crumb" aria-hidden="true"><AtlasIcon name="terminal" :size="16" /><span>Workspace</span><span class="crumb-separator">/</span><strong>{{ active.label }}</strong></div>
          <div class="top-actions">
            <span class="session-label"><span class="tiny-dot" /> Live session</span>
            <button type="button" class="atlas-icon-button" aria-label="Toggle color theme" title="Toggle color theme" @click="toggleTheme"><AtlasIcon :name="mode.value === 'light' ? 'moon' : 'sun'" :size="18" /></button>
          </div>
        </header>
        <main id="main" class="main-area" tabindex="-1">
          <NuxtPage />
        </main>
        <footer class="site-footer"><span class="footer-brand">VanSail IP Atlas</span><div><DatasetCredits /><a href="/data-license.txt" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" data-testid="data-license">Data terms</a></div><span class="footer-label">ATLAS / NETWORK TOOLS</span></footer>
      </div>

      <nav class="mobile-nav" aria-label="Mobile workspace">
        <NuxtLink v-for="link in links" :key="link.icon" :to="link.to" :class="{ active: link.active }" :aria-current="link.active ? 'page' : undefined" :prefetch="false">
          <AtlasIcon :name="link.icon" :size="20" /><span>{{ link.short }}</span>
        </NuxtLink>
      </nav>
    </div>
  </UApp>
</template>
