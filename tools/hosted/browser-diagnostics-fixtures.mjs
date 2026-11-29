// Explicit browser-facing fixtures. No test sends addresses to external providers.
const detection = new Set(['https://api4.ipify.org/?format=json','https://api6.ipify.org/?format=json'])
export const isDetection = request => request.method() === 'GET' && detection.has(request.url())
export const offlineDetection = route => route.fulfill({ status: 503, headers: { 'access-control-allow-origin': '*' } })

export async function installDiagnosticsFixtures(context, base) {
  const origin = new URL(base).origin
  const v4 = '203.0.113.1', v6 = '2001:db8::1'
  const counts = { detection: 0, signals: 0, trace: 0, dns: 0, edges: 0, unexpected: [] }
  const hosts = new Set(['api.ipquery.io','proxycheck.io','iplocate.io','ipfastcheck.com','ipwho.is','api.ffraud.com','api.layer3intel.com','myrealip.com','api.greynoise.io'])
  const cloud = new Map([['www.nodeseek.com', 'NRT'], ['www.chatgpt.com', 'SJC'], ['www.cloudflare.com', 'HKG'], ['1.1.1.1', 'LAX']])
  const cdns = new Map([['any.pops.fastly-analytics.com', {'x-served-by':'cache-lax25001-LAX'}],['djlzvy5xcvhxt.cloudfront.net', {'x-amz-cf-pop':'HKG1-P1'}],['cdn.jsdelivr.net', {'x-served-by':'cache-sjc101-SJC'}],['akamai-cdn.perfops.io',{}],['test.b-cdn.net',{'server':'BunnyCDN-DE1-123'}]])
  await context.addInitScript(() => {
    window.RTCPeerConnection = class {
      iceGatheringState = 'new'
      createDataChannel() { }
      async createOffer() { return {} }
      async setLocalDescription() {
        queueMicrotask(() => {
          this.onicecandidate({ candidate: { address: '192.0.2.23', type: 'srflx', candidate: 'candidate:1 1 udp 1 192.0.2.23 3478 typ srflx' } })
          this.onicecandidate({ candidate: { address: 'masked.local', type: 'host', candidate: 'candidate:2 1 udp 1 masked.local 3478 typ host' } })
          this.onicecandidate({ candidate: null })
        })
      }
      close() { }
    }
  })
  await context.route('**/*', async route => {
    const request = route.request(), url = new URL(request.url())
    const reply = (value, headers = {}) => route.fulfill({ json: value, headers: { 'access-control-allow-origin': '*', ...headers } })
    const trace = (ip, colo) => route.fulfill({ contentType: 'text/plain', headers: { 'access-control-allow-origin': '*' }, body: `h=${url.host}\nip=${ip}\ncolo=${colo}\nloc=HK\nhttp=http/3\ntls=TLSv1.3\nwarp=off\n` })
    if (url.origin !== origin && request.headers().referer) counts.unexpected.push('referrer')
    if (isDetection(request)) { counts.detection++; return reply({ ip: url.hostname.startsWith('api4') ? v4 : v6 }) }
    if (url.pathname === '/cdn-cgi/trace') {
      counts.trace++
      if (url.origin === origin) return trace(v4, 'HKG')
      if (cloud.has(url.hostname)) return trace(url.hostname === 'www.chatgpt.com' ? '192.0.2.23' : v4, cloud.get(url.hostname))
    }
    if (url.origin === origin) return route.continue()
    if (hosts.has(url.hostname)) {
      counts.signals++
      const ip = decodeURIComponent(url.pathname.split('/').at(-1))
      if (![v4, v6].includes(ip)) counts.unexpected.push('unexpected lookup')
      if (url.hostname === 'api.ipquery.io') return reply({ ip, isp: { asn: 'AS13335', org: 'Atlas Transit' }, risk: { is_vpn: ip === v6, risk_score: ip === v6 ? 28 : 66 } })
      if (url.hostname === 'ipwho.is') return reply({ ip, success: true, connection: { asn: 13335, org: 'Atlas Transit' } })
      // Playwright supplies an allow-origin header when a fulfillment omits it.
      // Send a different origin to exercise the browser's real CORS rejection.
      if (url.hostname === 'proxycheck.io') return reply({ status: 'ok', [ip]: { detections: { risk: 99 } } },
        { 'access-control-allow-origin': 'https://other-origin.example' })
      return offlineDetection(route)
    }
    if (url.hostname.endsWith('.u.fastly-analytics.com')) { counts.dns++; return reply({ dns_resolver_info: { ip: '192.0.2.53', as_number: 13335, as_name: 'Atlas Transit', cc: 'US' } }) }
    if (/\.dns[46]\.browserleaks\.net$/.test(url.hostname)) { counts.dns++; return reply({ '192.0.2.53': ['US', 'United States', 'Atlas Transit'] }) }
    if (cdns.has(url.hostname)) {
      counts.edges++
      return route.fulfill({ status: 200, body: 'probe', headers: { 'access-control-allow-origin': '*', 'access-control-expose-headers': '*', ...cdns.get(url.hostname) } })
    }
    counts.unexpected.push(url.hostname)
    return route.abort('blockedbyclient')
  })
  return { counts, v4, v6 }
}
