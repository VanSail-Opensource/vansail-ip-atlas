import type { DnsResult, Probe, RTCResult } from '~/lib/diagnostics'
import type { CreditDocument } from '~/lib/datasetCredits'
import type { LiveSignals } from '~/lib/liveSignals'
import { detectPublicIP, type PublicAddresses } from '~/lib/publicAddress'
import type { QualityAnswer } from '~/lib/via3'

type AddressRisk = { atlas: QualityAnswer | null; live: LiveSignals | null }
type OverviewAttribution = { releaseId: string; credits: CreditDocument }
const versions = [4, 6] as const
let identityJob: Promise<void> | undefined
let checksJob: Promise<void> | undefined
let lastDetected = 0
let boundAtlasInvalidation = false

export function useConnectivity() {
  const addresses = useState<PublicAddresses>('network-addresses', () => ({ 4: null, 6: null }))
  const risk = useState<Record<4 | 6, AddressRisk | null>>('network-risk', () => ({ 4: null, 6: null }))
  const attribution = useState<OverviewAttribution | null>('network-atlas-attribution', () => null)
  const detecting = useState('network-detecting', () => false)
  const detected = useState('network-detected', () => false)
  const checks = useState<{ rtc: RTCResult | null; dns: DnsResult | null; paths: Probe[]; hasRun: boolean }>('network-checks', () => ({ rtc: null, dns: null, paths: [], hasRun: false }))
  const checking = useState('network-checking', () => false)
  const checkedAt = useState<number | null>('network-checked-at', () => null)

  function clearAtlasRisk() {
    attribution.value = null
    for (const family of versions) {
      const entry = risk.value[family]
      if (entry) entry.atlas = null
    }
  }

  function detect(refresh = false) {
    if (!import.meta.client) return Promise.resolve()
    if (identityJob) return identityJob
    if (!refresh && detected.value && Date.now() - lastDetected < 5 * 60_000) return Promise.resolve()
    detecting.value = true
    identityJob = (async () => {
      await Promise.all(versions.map(async family => {
        const ip = await detectPublicIP(family)
        addresses.value[family] = ip
        risk.value[family] = null
        if (!ip) return
        risk.value[family] = { atlas: null, live: null }
        // Detection stays lightweight. Load either reader only for an address
        // we can assess, and keep their results independent.
        await Promise.allSettled([
          import('~/lib/atlasSession').then(async atlas => {
            if (!boundAtlasInvalidation) {
              atlas.atlasClient().addEventListener('invalidate', clearAtlasRisk)
              boundAtlasInvalidation = true
            }
            const { answer, credits } = await atlas.readAtlas('risk', ip, AbortSignal.timeout(10_000))
            const entry = risk.value[family]
            if (!entry || !('observedRisk' in answer) || !answer.observedRisk || answer.synthetic ||
                !credits || credits.mode !== 'production' || credits.release_id !== answer.releaseId) return
            // The overview can finish loading after a navigation. Keep its
            // release pin separate from the one for the current detail view.
            if (attribution.value?.releaseId !== answer.releaseId) {
              clearAtlasRisk()
              attribution.value = { releaseId: answer.releaseId, credits }
            }
            entry.atlas = answer.observedRisk
          }),
          import('~/lib/liveSignals').then(api => api.liveSignals(ip, refresh)).then(result => {
            const entry = risk.value[family]
            if (entry) entry.live = result
          }),
        ])
      }))
    })().catch(() => {}).finally(() => {
      if (versions.every(family => !risk.value[family]?.atlas)) attribution.value = null
      lastDetected = Date.now()
      detecting.value = false; detected.value = true; identityJob = undefined
    })
    return identityJob
  }

  function runChecks() {
    if (!import.meta.client) return Promise.resolve()
    if (checksJob) return checksJob
    const refresh = checks.value.hasRun
    checking.value = true
    checksJob = (async () => {
      const { discoverDNS, gatherRTC, traceProbe, traceTargets } = await import('~/lib/diagnostics')
      await Promise.allSettled([
        gatherRTC().then(result => { checks.value.rtc = result }),
        discoverDNS().then(result => { checks.value.dns = result }),
        Promise.all(traceTargets.slice(0, 4).map(target => traceProbe(target, refresh))).then(paths => { checks.value.paths = paths }),
      ])
      checkedAt.value = Date.now()
    })().catch(() => {}).finally(() => {
      checks.value.hasRun = true; checking.value = false; checksJob = undefined
    })
    return checksJob
  }

  return { addresses, risk, attribution, detecting, detected, checks, checking, checkedAt, detect, runChecks }
}
