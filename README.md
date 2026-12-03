# Don't Trust Me

A zero-trust security-header extension for Chromium and Firefox (Manifest V3).

It grades the response headers of every top-level page on a sliding scale of **A+ → F**,
and treats any document that **does not enforce a script-governing Content-Security-Policy**
as **Not Secure** — showing a full-page warning before the page renders, the same way a
browser treats a broken TLS certificate.

## Why this exists

HTTPS proves where a script *came from*, not that it is *safe*. On 16 November 2026 an
attacker exploited a flaw in Optimizely's Experimentation platform and wrote a loader into
customers' Project JavaScript (the **"OPTIMJACK"** incident). Report URI found the malicious
code in 188 of 1,611 snippets it checked, belonging to ~178 organisations including the BBC,
CNN, Zoom, HSBC and Salesforce. The snippets were still served from `cdn.optimizely.com` with
a valid certificate, so every browser trusted them.

Allowlisting that host in a CSP would not have stopped the poisoned script — but *other*
parts of a strict policy would have contained it:

- `script-src` blocks the second-stage loader
- `connect-src`, `img-src`, `form-action` block the exfiltration
- `frame-src` blocks hidden exploit frames
- `HttpOnly` keeps session cookies out of scripts
- `report-to` tells the site owner something went wrong

This extension puts the lesson that policy *should* matter into a tool: if a page sends no
enforced CSP that governs scripts, it gets the red badge and the warning page — period.

> This is a **privacy tool, not a privacy policy.** Everything is computed locally in your
> browser; the extension makes no network requests of its own. See [Privacy](#privacy).

---

## The model

### Verdicts

| Verdict | Criteria | Default treatment |
|---|---|---|
| **Not Secure** | Plain HTTP, **or** no enforced CSP whose policy contains `script-src`, `script-src-elem` or `default-src`. Report-Only does not count, and neither does a policy that only sets `frame-ancestors` or `upgrade-insecure-requests`. | Pre-render interstitial, red icon, grade F |
| **Weak** | A CSP is present but scripts are effectively unrestricted: `*`, `http:`, `https:` or `data:` in the effective script source list without `'strict-dynamic'`, or `'unsafe-inline'` without a nonce/hash. Also any D or F. | Red badge, warning bar, sensitive-field warnings |
| **Partial** | Grade B or C | Amber badge |
| **Secure** | Grade A or A+ | Green badge |
| **Unverified** | No header data for the document (served from a service-worker cache, back/forward cache, opened before install, …) | Grey badge and a **Re-check** button |

The interstitial threshold is configurable: **Not Secure only** (default), **Weak and below**,
or **Never** (badge only).

### Scoring

Every analysis starts at **100** and is adjusted by the weights in [`src/analyzer/policy.ts`](src/analyzer/policy.ts)
(these are tunable — edit there to retune). Grade bands: `A+ ≥ 100`, `A ≥ 90`, `B ≥ 75`,
`C ≥ 60`, `D ≥ 45`, otherwise **F**. Any "hard fail" (plain HTTP `T1`, or no enforced
script-governing CSP `C1`) forces grade **F** outright.

| ID | Finding | Penalty | Why it matters (OPTIMJACK mapping) |
|---|---|---|---|
| T1 | Document over HTTP | hard F | No integrity at all |
| C1 | No enforced CSP governing scripts | hard F | Any injected/compromised script runs freely |
| C3 | Script sources allow `*`, `http:`, `https:`, `data:` | −35 | Loader pulls its second stage from anywhere |
| C4 | `'unsafe-inline'` without nonce/hash | −30 | Injected inline code runs |
| C5 | `'unsafe-eval'` | −10 | `eval`/`atob`-style unpacking |
| C6 | Host allowlist without nonce/hash/`'strict-dynamic'` | −10 | Trusts every file on a vendor host (the OPTIMJACK vector) |
| C7 | `object-src` not `'none'` | −10 | Plugin-based script execution |
| C8 | `base-uri` missing | −5 | Relative script URLs can be hijacked |
| E1 | `connect-src` unrestricted | −15 | Exfiltration via `fetch`/XHR (`card.php`) |
| E2 | `frame-src`/`child-src` unrestricted | −10 | Hidden frames loading exploit kits |
| E3 | `form-action` missing | −5 | Forms posted to attacker hosts |
| E4 | `img-src` unrestricted | −5 | Exfiltration through image beacons |
| R1 | No `report-to`/`report-uri` | −5 | The site owner never finds out |
| H1 | No `frame-ancestors` and no X-Frame-Options | −15 | Clickjacking |
| H2 | HSTS missing (on HTTPS) | −20 | SSL-strip downgrade |
| H3 | HSTS `max-age` under one year | −10 | Weak downgrade protection |
| H4 | `X-Content-Type-Options: nosniff` missing | −10 | MIME-confusion script execution |
| H5 | `Referrer-Policy` missing or unsafe | −5 | URL leakage |
| H6 | `Permissions-Policy` missing | −5 | Camera, mic, payment APIs left open |
| H7 | `COOP` missing or `unsafe-none` | −5 | Cross-window attacks |
| K1 | A `Set-Cookie` without `Secure` (HTTPS) | −10 | Cookie theft over the network |
| K2 | A `Set-Cookie` without `HttpOnly` | −5 | Cookies readable by injected script |

Bonuses: +10 for a strict CSP (nonce or hash plus `'strict-dynamic'`, no host allowlist),
+5 for `require-trusted-types-for 'script'`, +5 for HSTS `includeSubDomains; preload`.

`COEP`, `COOP`, `X-XSS-Protection` and server/framework disclosure show as **informational**
findings only and don't affect the score.

---

## Features

- **Per-document A+ → F grading** of every top-level HTTP(S) page, with plain-language findings and a "how to fix it" for site owners.
- **Pre-render interstitial** that blocks any *Not Secure* page before scripts run, modelled on the browser's certificate error page, with a deliberate, scoped **Proceed (unsafe)** path (this tab, 24 hours, or always).
- **Per-tab toolbar icon + badge** that the page cannot spoof — this is the indicator users can trust; in-page warnings are advisory only.
- **In-page warnings** on *Weak* pages and on sensitive fields (`[type=password]`, card fields, wallet-address inputs), mirroring Chrome's "Login not secure" on HTTP.
- **Trust list, exclusions and tunable threshold**, with a JSON export/import and **no telemetry**.

---

## How it works

```
 navigation (main_frame GET)
        │
        ▼
 ┌────────────────────────────── Chromium ──────────────────────────────┐
 │ DNR dynamic rule "gate" (response stage, Chrome 128+)                 │
 │   no script-governing CSP & not 3xx & not download & HTML             │
 │   → redirect to pages/interstitial.html#<url>  (page never renders)   │
 │ webRequest.onHeadersReceived (observe, extraHeaders) ─► analyzer       │
 └───────────────────────────────────────────────────────────────────────┘
 ┌────────────────────────────── Firefox ───────────────────────────────┐
 │ webRequest.onHeadersReceived (blocking) ─► analyzer ─► redirectUrl     │
 │   or append CSP header ("no-JS" mode)  (pre-render gate)              │
 └───────────────────────────────────────────────────────────────────────┘
        │ report
        ▼
 background: tab-state (storage.session) ─► action icon/badge
        │                                  ─► content script (bar, field warnings)
        └─► popup / interstitial (React) via typed, sender-validated messages
```

### The pure analyzer

`src/analyzer/` is **plain TypeScript with no browser APIs** — it's what makes the logic
testable and reusable.

- **`csp.ts`** — parses one or more CSP policies (including several `Content-Security-Policy`
  headers and comma-joined policies). Computes the effective directive for each fetch type,
  falling back through `script-src-elem` → `script-src` → `default-src`. Detects nonces,
  hashes, `'strict-dynamic'`, wildcards, scheme and keyword sources. Multiple policies are
  **intersected, so the strictest one wins.**
- **`headers.ts`** — HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy, COOP/CORP/COEP, and `Set-Cookie` flags.
- **`findings.ts`** — the finding catalogue: id, severity, category, a plain-language "why",
  a fix, and an MDN link.
- **`score.ts`** — applies the weights and produces the grade and verdict.
- **`index.ts`** — exposes `analyze({ url, statusCode, headers }) → Report`. It **never throws**;
  an internal error fails closed to *Not Secure* rather than leaking a bypass.

### Enforcement

`src/enforcement/index.ts` picks the path from the runtime URL (`moz-extension:` ⇒ Firefox):

- **Chromium** — a DeclarativeNetRequest rule with a response-stage `redirect` condition
  (Chrome 128+) that redirects to the interstitial before any script runs.
- **Firefox** — a blocking `webRequest.onHeadersReceived` listener that either redirects or
  appends a no-JS CSP.

The interstitial "Proceed" target comes from the background's record of the blocked
navigation (never the URL hash) and is parsed with `URL`, only accepting `http:`/`https:`,
which blocks `javascript:` injection.

---

## Project layout

```
dont-trust-me/
  package.json  tsconfig.json  vitest.config.ts  playwright.config.ts
  extension.config.js             # Extension.js per-browser profile / CI flags
  manifest.json
  pages/interstitial.html         # Extension.js special folder → dist/<browser>/pages/
  src/
    analyzer/                     # pure, browser-free core (the heart of the tool)
    enforcement/                  # Chromium (DNR) vs Firefox (webRequest) behind one interface
    background/                   # tab-state, icon/badge, message router, settings-store
    content/                      # warning bar + field warnings (plain TS, isolated world)
    interstitial/ popup/ options/ ui/   # React pages
    shared/                       # contracts + settings + url helpers
    images/                       # per-state icons
  tests/unit/                     # Vitest
  tests/fixtures/headers/*.json   # header fixtures
  e2e/                            # Playwright gate spec + Firefox runner
  plans/                          # the implementation plan & status log
```

---

## Getting started

### Requirements

- **Node 18+** (developed against Node 26)
- **npm 11+**
- A Chromium-family browser (Chrome 128+, Edge, Brave, Opera) and/or **Firefox 140+**

### Install

```bash
npm install
```

### Development

```bash
npm run dev            # dev build for Chromium
npm run dev:firefox    # dev build for Firefox
```

### Build / package

```bash
npm run build          # build Chrome + Firefox
npm run build:chrome   # Chrome only
npm run build:firefox  # Firefox only
npm run package        # both, as zips
```

### Test

```bash
npm test               # unit tests (Vitest) — 41 tests, ~0.4s
npm run typecheck      # tsc --noEmit
npm run e2e            # Playwright, Chromium (builds the extension first)
npm run e2e:firefox    # Firefox: build, then run the e2e runner
npm run lint:firefox   # web-ext lint on the Firefox build
```

---

## Privacy

- All analysis runs **locally**. The extension makes no network requests of its own.
- The only optional outbound call is a single `fetch(url, { credentials: "omit", cache: "no-store" })`
  to the site being checked, only when a page is *Unverified* and you tap **Re-check**.
- Privileged messages (bypass, trust, settings) are accepted only from extension pages,
  checked via `sender.url`. The content script can only *receive* verdicts.
- Extension pages ship with a strict default CSP (`script-src 'self'; object-src 'self'`):
  no remote code, no `eval`, no `dangerouslySetInnerHTML`. Header values are untrusted input
  and are always rendered as text.
- `data_collection_permissions: { required: ["none"] }` is declared for the Web Store.

---

## Edge cases & limitations

- **CSP via `<meta>`** — the gate only sees headers, so such sites get the interstitial.
  This is by design (a meta policy can't set `frame-ancestors`, `sandbox`, or reporting).
- **The request still reaches the server** — the gate acts on the *response*, so the server
  receives the request and cookies. What's prevented is rendering and script execution.
- **Cache / SW-served pages** never reach the network layer, so they show as *Unverified*
  (or reuse a cached report) until a Re-check.
- **POST navigations aren't gated** (to avoid re-submitting forms); they're still graded.
- **Chromium "Weak" gating works before render only from the second visit**, via learned rules.
- **Many interstitials at first** — most of the web sends no script-governing CSP. The
  tab/24h/always trust options and the no-JS mode keep it usable.
- **Headers measure policy, not behaviour.** An A-graded site can still be compromised through
  an allowlisted vendor; a runtime third-party script monitor is planned for a later phase.

---

## Roadmap

- **Phase 2 · Runtime monitor** — an inventory of third-party scripts per page (with SRI
  presence on cross-origin scripts), trust-on-first-use baselines that alert on new script
  origins or outbound connection domains, detection of hidden iframes and `atob`-decoded
  scripts, a bundled static DNR blocklist of known indicators, and an optional "Protected mode"
  that applies a user-side CSP from the learned baseline.
- **Phase 3 · Later** — subframe grading, a Safari build (monitor-only), enterprise
  `storage.managed` policies, internationalisation, an accessibility audit, and per-site
  grade history.

Full details and evidence are in [`plans/`](plans/).

---

## License

MIT
