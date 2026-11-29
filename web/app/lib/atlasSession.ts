import { AtlasClient, type RiskView, type OverviewAnswer, type LookupAnswer, type ClassCView } from './via3.ts'
import { loadDatasetCredits, type CreditDocument } from './datasetCredits.ts'

type Action = 'overview' | 'risk' | 'classCView' | 'lookup'
type Answer = OverviewAnswer | RiskView | LookupAnswer | ClassCView
type Verified = { answer: Answer; credits: CreditDocument | null; until: number }
let client: AtlasClient | undefined
const answers = new Map<string, Verified>()
let epoch = 0

export function atlasClient() {
  if (!client) {
    client = new AtlasClient()
    client.addEventListener('invalidate', clearAnswers)
  }
  return client
}
function clearAnswers() { epoch++; answers.clear() }
export function clearAtlas() { clearAnswers(); client?.clear() }

function cacheable(answer: Answer) {
  if (!('bgp' in answer)) return true
  return answer.asns.length <= 8 && answer.bgp.paths.length <= 20 &&
    answer.bgp.relationships.length <= 100 && answer.bgp.paths.every(path => path.asns.length <= 40) &&
    answer.asns.every(asn => asn.prefixes.length <= 150)
}

// Reuse verified views, not just fetched bytes. The worker independently
// checks the release lease. An invalidation discards every projected result.
export async function readAtlas(action: Action, q: string, signal: AbortSignal, force = false): Promise<Verified> {
  const key = action + ':' + q
  if (!force && !signal.aborted) {
    for (const match of action === 'overview' || action === 'risk' ? [key, 'lookup:' + q] : [key]) {
      const entry = answers.get(match)
      if (entry && entry.until > Date.now() && entry.answer.validUntil * 1000 > Date.now()) {
        answers.delete(match); answers.set(match, entry)
        return entry
      }
    }
  }
  const reader = atlasClient(), started = epoch
  const answer = await reader[action](q, signal)
  if (Date.now() >= answer.validUntil * 1000) throw new Error('release_expired')
  let credits: CreditDocument | null = null
  if (!answer.synthetic) {
    // Within the same short lease, share the already verified release-bound
    // credit bytes. Never reuse any credit document for a different release.
    for (const entry of force ? [] : answers.values()) {
      if (entry.until > Date.now() && entry.answer.releaseId === answer.releaseId && entry.credits) { credits = entry.credits; break }
    }
    credits ??= await loadDatasetCredits(answer.releaseId, AbortSignal.any([signal, AbortSignal.timeout(10_000)]))
    if (credits.mode !== 'production') throw new Error('release_credits')
  }
  if (signal.aborted || started !== epoch) throw new Error('release_changed')
  if (Date.now() >= answer.validUntil * 1000) throw new Error('release_expired')
  const verified = { answer, credits, until: Math.min(Date.now() + 40_000, answer.validUntil * 1000) }
  if (cacheable(answer)) {
    answers.delete(key); answers.set(key, verified)
    while (answers.size > 12) answers.delete(answers.keys().next().value!)
  }
  return verified
}
