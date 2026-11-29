export type Environment = {
  fingerprint: string | null; timezone: string; utcOffset: string; language: string;
  languages: string; platform: string; browser: string; webgl: string; gpuVendor: string;
  fonts: string[]; emojiStyle: string; locale: string; numberSample: string; dateSample: string;
  calendar: string; numberingSystem: string; hourCycle: string; screen: string; pixelRatio: string; colorDepth: string;
  cores: string; memory: string; touch: string; reducedMotion: string; colorScheme: string;
}

function fontList() {
  const ctx = document.createElement('canvas').getContext('2d')
  if (!ctx) return []
  const sample = 'mmmmmmmmmwwwww 01234567890'
  const groups = ['monospace', 'sans-serif', 'serif']
  const width = (name: string) => { ctx.font = '40px ' + name; return ctx.measureText(sample).width }
  const baselines = groups.map(width)
  const candidates = ['Arial', 'Helvetica Neue', 'Segoe UI', 'Verdana', 'Georgia', 'Times New Roman', 'Menlo', 'Consolas', 'Noto Sans', 'DejaVu Sans', 'Apple Color Emoji', 'Segoe UI Emoji', 'Noto Color Emoji']
  return candidates.filter(font => groups.some((group, i) => width(`"${font}", ${group}`) !== baselines[i]))
}

function glInfo() {
  try {
    const gl = document.createElement('canvas').getContext('webgl', { antialias: false })
    if (!gl) return ['Unavailable', 'Unavailable'] as const
    const ext = gl.getExtension('WEBGL_debug_renderer_info')
    const renderer = ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)
    const vendor = ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR)
    gl.getExtension('WEBGL_lose_context')?.loseContext()
    return [String(renderer || 'Withheld'), String(vendor || 'Withheld')] as const
  } catch { return ['Unavailable', 'Unavailable'] as const }
}

export async function readEnvironment(): Promise<Environment> {
  const { timezone, locale, calendar, numberingSystem, hourCycle } = (() => {
    const dt = Intl.DateTimeFormat(undefined, { hour: 'numeric' }).resolvedOptions()
    return { ...dt, timezone: dt.timeZone ?? 'Unknown' }
  })()
  const client = navigator as Navigator & { userAgentData?: { platform?: string; brands?: { brand: string; version: string }[] }; deviceMemory?: number }
  const ua = navigator.userAgent
  const platform = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)
    ? 'iOS / iPadOS' : client.userAgentData?.platform || navigator.platform || 'Unavailable'
  const browser = client.userAgentData?.brands?.filter(row => !/not.?a.?brand/i.test(row.brand)).map(row => `${row.brand} ${row.version}`).join(' · ') || ua
  const [webgl, gpuVendor] = glInfo()
  const fonts = fontList()
  const exampleDate = new Date(2026, 10, 29, 13, 45)
  const offset = new Date().getTimezoneOffset(), hh = String(Math.floor(Math.abs(offset) / 60)).padStart(2, '0'), mm = String(Math.abs(offset) % 60).padStart(2, '0')
  const data = {
    timezone, utcOffset: `UTC${offset > 0 ? '−' : '+'}${hh}:${mm}`, language: navigator.language,
    languages: navigator.languages.join(', '), platform, browser, webgl, gpuVendor, fonts,
    emojiStyle: fonts.find(name => /emoji/i.test(name)) ?? 'System emoji fallback',
    locale, numberSample: new Intl.NumberFormat().format(12345.67), dateSample: new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' }).format(exampleDate),
    calendar, numberingSystem, hourCycle: hourCycle ?? 'Unknown', screen: `${screen.width} × ${screen.height}`,
    pixelRatio: `${window.devicePixelRatio}×`, colorDepth: `${screen.colorDepth}-bit`,
    cores: String(navigator.hardwareConcurrency || 'Unavailable'), memory: client.deviceMemory ? `${client.deviceMemory} GB (rounded)` : 'Withheld',
    touch: `${navigator.maxTouchPoints} points`,
    reducedMotion: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'Reduced' : 'Standard',
    colorScheme: matchMedia('(prefers-color-scheme: dark)').matches ? 'Dark' : 'Light',
  }
  let fingerprint: string | null = null
  try {
    // A local snapshot, not a durable user identifier. Never transmitted.
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(data)))
    fingerprint = [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('')
  } catch { /* Non-secure browsing contexts may withhold SubtleCrypto. */ }
  return { fingerprint, ...data }
}
