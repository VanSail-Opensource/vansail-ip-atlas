import type { LiveSignals } from '~/lib/liveSignals'

export function useLiveAddress(current: Ref<string>) {
  const data = shallowRef<LiveSignals | null>(null)
  const loading = ref(false)
  let generation = 0
  let ready = false
  async function load(refresh = false, onlyCached = false) {
    const attempt = ++generation
    const ip = current.value
    data.value = null
    loading.value = false
    if (!import.meta.client || !ip || ip.startsWith('AS')) return
    try {
      const { cachedLiveSignals, liveSignals } = await import('~/lib/liveSignals')
      if (generation !== attempt) return
      const result = onlyCached ? cachedLiveSignals(ip) : liveSignals(ip, refresh)
      if (!result) return
      loading.value = true
      const value = await result
      if (generation === attempt) data.value = value
    } catch { /* Local Atlas remains usable if every live provider is unavailable. */ }
    finally { if (generation === attempt) loading.value = false }
  }
  onMounted(() => { ready = true; void load(false, true) })
  watch(current, () => { if (ready) void load(false, true) })
  onBeforeUnmount(() => { generation++ })
  return { data, loading, run: () => load(Boolean(data.value)) }
}
