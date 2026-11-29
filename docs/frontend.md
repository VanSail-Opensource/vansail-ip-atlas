# Atlas network workspace

The Nuxt site is static. The verified VIA3 database, the observed-risk model,
deep links, and dataset credit verification remain unchanged. The new interface
defaults to dark, with a sidebar on laptops and a bottom dock on phones. It
retains a light theme, keyboard controls, and reduced-motion support. Native
CSS animates the instrument panels without a startup animation runtime.

| Screen | Path | Data |
| --- | --- | --- |
| Network overview | `/ip` | Public IPv4 and IPv6, a per-address risk mark, WebRTC and resolver observations, and four browser path measurements |
| ASN explorer | `/asn`, `/ip/asn?q=…` | Verified ASN risk, operators, and paged prefixes. An IP lookup can optionally fill identity gaps. |
| CDN nodes | `/cdn` | The site's own Cloudflare trace, four separate Cloudflare destination traces, and exposed headers from other CDNs |
| Browser environment | `/environment` | A local fingerprint, timezone, locale, platform, WebGL, font detection and emoji samples |
| IP details | `/details`, `/ip/overview?q=…` | Usage and allocation with existing Observed risk, Class C / IPv6 subnet, BGP, and ASN subviews |

## Browser diagnostics

- IPv4 and IPv6 are detected independently through family-specific ipify
  endpoints. Undetected does not prove the protocol is absent. The overview
  automatically queries live signals for the detected IPs. Manually entered
  IPs use the static atlas unless the user requests live signals, or the same
  IP's live results are already cached.
- Live requests are bounded, concurrent, and use readable CORS responses with
  no credentials or referrer. Keep only projected, in-memory results. Do not
  use a server proxy, credentials, or opaque responses as a workaround.
  Failed, unsupported, mismatched, and rate-limited responses add no score.
  The live mark takes the strongest available provider score or positive
  flag floor. The overview takes the maximum of that mark and the verified
  per-IP score. Missing evidence and a numeric zero never mean safe. Atlas
  score, reasons, coverage, and ASN-wide risk remain independently verified.
  Conflicting live identity votes require a strict majority.
- A connection check runs only on request. STUN collects browser ICE
  candidates without microphone or camera access. A different observed public
  IP is a routing signal. DNS probes use fresh random hostnames against Fastly
  and BrowserLeaks and show the reported resolver addresses. An optional
  expected-IP list lets users check for unexpected resolvers. If no resolver
  is returned, the result is inconclusive. Neither test can rule out all leaks.
- Cloudflare traces and CDN probes run in the current browser. Display
  a colo or node only if the response exposes one. A TLS failure, unreadable
  CORS response, missing trace, or blocked connection cannot establish an edge
  location. Browser latency includes the measured HTTP request, not ICMP.
- The environment fingerprint hashes the displayed local snapshot in memory.
  It is not sent to a server, stored as a tracking identifier, or guaranteed
  unique. The renderer or other fields can be withheld, and font detection
  samples a bounded list rather than enumerating the device's installed fonts.

Diagnostic responses are cached in the tab across navigation. Same-origin
VIA3 projections share a short cache bounded by the verified release and its
expiry. The worker overlaps up to three independent containers of at most
2 MiB compressed each. It keeps large reads sequential and preserves the
existing decoded and query budgets. No diagnostic response enters VIA3, the
compiler, or a dataset credit document.

## CI

Push and pull request checks classify the full Git diff. UI-only changes still
run the Nuxt build, browser functionality, and static synthetic fixture checks,
but skip source intake, real data packaging, and native/browser stress and
performance jobs. The automatic production intake does not start for a
frontend-only push. The next scheduled data refresh, or an explicit workflow
dispatch, follows the unchanged verified candidate and promotion chain for
current main. Mixed or unrecognized changes run all gates.

The diagnostic browser regressions use intercepted contract fixtures so a
vendor outage cannot break integration or send test addresses externally.
The referenced diagnostic patterns come from [SKK's WebRTC, DNS, split routing
and CDN tools](https://ip.skk.moe/) and [Net.Coffee's reachability view](https://ip.net.coffee/link/).
