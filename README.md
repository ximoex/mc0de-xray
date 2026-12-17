# mC0de X-Ray v1.2.6

Offline & online website diagnostics with copy-ready Apache, Nginx, and HTML fixes.

## Features
- **3-Sample Performance Averaging:** Measures average, min, and max header latency (TTFB) across 3 probes (or use `--fast` for 1 probe).
- **Copy-Ready Remediation Snippets:** Generates ready-to-paste Nginx, Apache, and HTML fixes for every warning or failure.
- **Local Scan History & Before/After Diffing:** Stores the first snapshot in `~/.mc0de-xray/history.json` and subsequent snapshots in adjacent files. Repeat scans show score and latency differences. History keys store origin+path only (no query, fragment, or credentials); legacy entries are sanitized on load. Sensitive query values are also redacted in on-screen/exported reports.
- **Branded HTML, TXT, JSON & CSV Exports:** Interactive dark-mode HTML reports with one-click snippet copy (`[h]tml`), plain text (`[t]xt`), JSON (`[j]son`), CSV (`[c]sv`), or `[a]ll` / `--export`.
- **Network safety:** Rejects embedded credentials; blocks public→private/link-local redirect hops (DNS resolved then pinned) while still allowing explicitly local start URLs.

## Usage
- **Interactive Mode:** `node mc0de-xray.cjs`
- **Direct Scan:** `node mc0de-xray.cjs mc0de.com`
- **Single-Probe Fast Scan:** `node mc0de-xray.cjs mc0de.com --fast`
- **JSON Output:** `node mc0de-xray.cjs mc0de.com --json`
- **Export:** `node mc0de-xray.cjs mc0de.com --export all --out ./reports`
- **View History:** `node mc0de-xray.cjs --history`
- **Version:** `node mc0de-xray.cjs --version`

Install from npm:

```bash
npx mc0de-xray mc0de.com
npm install -g mc0de-xray
```

Or run it from a downloaded copy: from the extracted folder you can run `node mc0de-xray.cjs` or `npm install -g .` locally.

## Exit codes
- **0** — Scan completed without FAIL checks.
- **1** — Invalid arguments, fatal scan failure, or export failure.
- **2** — Completed with one or more FAIL checks, or an inconclusive Cloudflare-blocked audit (HTTP 403 with `cf-ray`). WARN alone still exits 0.

When a response is HTTP 403 and includes a `cf-ray` header, X-Ray treats the audit as **inconclusive**: remaining SEO/A11Y/security checks are skipped, `score` is `null`, and TXT/JSON/HTML/CSV reports show Inconclusive instead of a website score (exit code 2).

## Requirements
Node.js 18+ (Windows, macOS, Linux). Zero runtime npm dependencies. No telemetry. Live targets require network access. Each request hop has a 10-second wall-clock deadline; three probes and redirects can take longer overall. HTML collection is limited to 16 MiB.

## Scope and privacy
Reports and the most recent 100 scan snapshots are stored locally; history entries keep only origin+path. Sensitive query parameter values are redacted in displayed/exported output. History is append-only. The latest 100 entries are displayed. Older files remain on disk. To clear history, remove history.json and its .snapshot-* siblings in ~/.mc0de-xray/. Static checks are heuristic. Review suggested settings before applying them.

## License
MIT - see LICENSE.txt.

The shared address check is supplemented by reserved-range filtering. DNS resolution is time-bounded. Local testing is limited to loopback.

## Links

- Website: [mc0de.com](https://mc0de.com/)
- Source code: [github.com/ximoex/mc0de-xray](https://github.com/ximoex/mc0de-xray)
- npm: [npmjs.com/package/mc0de-xray](https://www.npmjs.com/package/mc0de-xray)

© 2026 mC0de. Released under the MIT License.
