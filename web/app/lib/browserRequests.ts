import { parseInput } from './query.ts'

export function asRecord(input: unknown): Record<string, unknown> {
  return input !== null && typeof input === 'object' && !Array.isArray(input) ? input as Record<string, unknown> : {}
}

export function label(input: unknown): string | null {
  return typeof input === 'string' ? input.replace(/[\p{Cc}\p{Cf}]/gu, '').trim().slice(0, 180) || null : null
}

export function ipLiteral(input: unknown): string | null {
  if (typeof input !== 'string') return null
  try { const value = parseInput(input); return value.kind === 'ip' ? value.canonical : null } catch { return null }
}

export function asNumber(input: unknown): number | null {
  if (typeof input !== 'number' && typeof input !== 'string') return null
  try { const value = parseInput(String(input)); return value.kind === 'asn' ? Number(value.canonical.slice(2)) : null } catch { return null }
}

export const familyOf = (ip: string) => ip.includes(':') ? 6 : 4

// Stay in the secure browser fetch model. An unreadable response is not data.
export async function browserGet(url: string, timeout = 4_200, fetcher: typeof fetch = fetch): Promise<Response> {
  const response = await fetcher(url, {
    mode: url.startsWith('/') ? 'same-origin' : 'cors',
    credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store',
    signal: AbortSignal.timeout(timeout),
  })
  if (!response.ok || response.type === 'opaque') {
    void response.body?.cancel().catch(() => {})
    throw new Error('unavailable')
  }
  return response
}

export async function boundedText(response: Response, maximum = 48_000): Promise<string> {
  if (!response.body) throw new Error('invalid_response')
  if (Number(response.headers.get('content-length')) > maximum) {
    void response.body.cancel().catch(() => {})
    throw new Error('invalid_response')
  }
  const reader = response.body.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: true })
  let text = '', bytes = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) return text + decoder.decode()
      bytes += value.byteLength
      if (bytes > maximum) throw new Error('invalid_response')
      text += decoder.decode(value, { stream: true })
    }
  } finally {
    await reader.cancel().catch(() => {})
    reader.releaseLock()
  }
}

export async function browserJSON(url: string, timeout?: number, fetcher?: typeof fetch): Promise<unknown> {
  return JSON.parse(await boundedText(await browserGet(url, timeout, fetcher)))
}

// Bounded, in-tab cache that coalesces work across routes without persisting IPs.
export class SessionCache<K, V> {
  private entries = new Map<K, { until: number; pending: boolean; promise: Promise<V> }>()
  private max: number
  private now: () => number
  constructor(max: number, now: () => number = Date.now) { this.max = max; this.now = now }
  get(key: K): Promise<V> | undefined {
    const entry = this.entries.get(key)
    if (!entry || (!entry.pending && entry.until <= this.now())) { this.entries.delete(key); return }
    this.entries.delete(key)
    this.entries.set(key, entry)
    return entry.promise
  }
  load(key: K, task: () => Promise<V>, ttl: (value: V) => number, refresh = false): Promise<V> {
    const existing = this.entries.get(key)
    const cached = !refresh || existing?.pending ? this.get(key) : undefined
    if (cached) return cached
    const entry = { until: 0, pending: true, promise: Promise.resolve().then(task) }
    this.entries.delete(key)
    this.entries.set(key, entry)
    while (this.entries.size > this.max) this.entries.delete(this.entries.keys().next().value!)
    void entry.promise.then(value => {
      entry.pending = false
      entry.until = this.now() + ttl(value)
    }, () => { if (this.entries.get(key) === entry) this.entries.delete(key) })
    return entry.promise
  }
}
