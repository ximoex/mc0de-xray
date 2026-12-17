#!/usr/bin/env node
"use strict";

const http = require("http");
const https = require("https");
const dns = require("dns");
const net = require("net");
const fs = require("fs");
const path = require("path");
const os = require("os");
const readline = require("readline");
const { performance } = require("perf_hooks");
const { promisify } = require("util");

const dnsLookup = promisify(dns.lookup);

const VERSION = "1.2.6";
const REQUEST_TIMEOUT_MS = 10000;
const MAX_REDIRECTS = 5;
const MAX_BODY_BYTES = 16 * 1024 * 1024;
const HISTORY_DIR = path.join(os.homedir(), ".mc0de-xray");
const HISTORY_FILE = path.join(HISTORY_DIR, "history.json");
const MAX_HISTORY_ENTRIES = 100;
const USER_AGENT = `mC0de-XRay/${VERSION}`;

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "auth",
  "authorization",
  "api_key",
  "apikey",
  "key",
  "password",
  "passwd",
  "secret",
  "session",
  "sessionid",
  "sid",
  "jwt",
  "signature",
  "sig",
  "credential",
  "credentials",
]);

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
  cyan: "\x1b[36m",
  magenta: "\x1b[35m",
};

function colorize(text, code, enabled = true) {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

// One String.raw template; backtick via interpolation.
const ASCII_BANNER = String.raw`
  __  __  ____ ___      _
 |  \/  |/ ___/ _ \  __| | ___
 | |\/| | |  | | | |/ _${"`"} |/ _ \
 | |  | | |__| |_| | (_| |  __/
 |_|  |_|\____\___/ \__,_|\___|
`;

function printBanner(useColor = true) {
  console.log(colorize(ASCII_BANNER, ANSI.green + ANSI.bold, useColor));
  console.log(
    colorize(`mC0de X-Ray v${VERSION}`, ANSI.bold, useColor) +
      colorize(" | Local & Web Diagnostics + Fix Engine", ANSI.dim, useColor)
  );
  console.log("");
}

// ===== mC0de net-safety v1.0.1 START =====
function expandIpv6Hextets(ip) {
  const normalized = String(ip || "")
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  if (normalized.includes(".")) {
    // Dotted IPv4 tail (e.g. ::ffff:127.0.0.1) — split and convert last part later via caller.
  }
  const sides = normalized.split("::");
  if (sides.length > 2) return null;
  const head = sides[0] ? sides[0].split(":") : [];
  const tail = sides.length === 2 && sides[1] ? sides[1].split(":") : [];
  if (sides.length === 1) {
    if (head.length !== 8) return null;
    return head.map((h) => h || "0");
  }
  // Drop a trailing dotted IPv4 from tail for hextet count, expand as two hextets.
  let ipv4Tail = null;
  if (tail.length && /^\d+\.\d+\.\d+\.\d+$/.test(tail[tail.length - 1])) {
    ipv4Tail = tail.pop().split(".").map(Number);
  }
  const missing = 8 - head.length - tail.length - (ipv4Tail ? 2 : 0);
  if (missing < 0) return null;
  const mid = Array(missing).fill("0");
  const hextets = [...head, ...mid, ...tail];
  if (ipv4Tail) {
    hextets.push(((ipv4Tail[0] << 8) | ipv4Tail[1]).toString(16));
    hextets.push(((ipv4Tail[2] << 8) | ipv4Tail[3]).toString(16));
  }
  if (hextets.length !== 8) return null;
  return hextets.map((h) => h || "0");
}

function ipv4FromHextetPair(hi, lo) {
  const a = parseInt(hi, 16);
  const b = parseInt(lo, 16);
  if (!Number.isFinite(a) || !Number.isFinite(b)) return null;
  return `${(a >> 8) & 255}.${a & 255}.${(b >> 8) & 255}.${b & 255}`;
}

function isPrivateIp(ip) {
  if (!ip) return false;
  const clean = String(ip).replace(/^\[|\]$/g, "");
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    if (parts[0] === 10) return true;
    if (parts[0] === 127) return true;
    if (parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true; // CGNAT
    return false;
  }
  if (net.isIPv6(clean)) {
    const hextets = expandIpv6Hextets(clean);
    if (!hextets) return false;
    const first = parseInt(hextets[0], 16);
    // Loopback ::1 and unspecified ::
    const allZero = hextets.every((h) => parseInt(h, 16) === 0);
    if (allZero) return true;
    if (
      hextets.slice(0, 7).every((h) => parseInt(h, 16) === 0) &&
      parseInt(hextets[7], 16) === 1
    ) {
      return true;
    }
    // Unique local fc00::/7
    if ((first & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10
    if ((first & 0xffc0) === 0xfe80) return true;
    // IPv4-mapped ::ffff:0:0/96 (dotted or hex, e.g. ::ffff:7f00:1)
    const mapped =
      hextets.slice(0, 5).every((h) => parseInt(h, 16) === 0) &&
      parseInt(hextets[5], 16) === 0xffff;
    if (mapped) {
      const v4 = ipv4FromHextetPair(hextets[6], hextets[7]);
      return v4 ? isPrivateIp(v4) : false;
    }
    // Deprecated IPv4-compatible ::a.b.c.d (hex form in last 32 bits)
    if (hextets.slice(0, 6).every((h) => parseInt(h, 16) === 0)) {
      const v4 = ipv4FromHextetPair(hextets[6], hextets[7]);
      if (v4 && v4 !== "0.0.0.0" && v4 !== "0.0.0.1") return isPrivateIp(v4);
    }
    return false;
  }
  return false;
}

// Supplement the immutable shared check with non-public special-use ranges.
function nonPublic(address) {
  if (!net.isIP(address) || isPrivateIp(address)) return true;
  if (net.isIPv4(address)) {
    const [a,b,c,d] = address.split(".").map(Number);
    return a >= 224 || (a === 192 && (
      (b === 0 && (c === 2 || (c === 0 && d !== 9 && d !== 10))) ||
      (b === 88 && c === 99))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113);
  }
  const [a,b] = expandIpv6Hextets(address).map(h => parseInt(h,16));
  return (a & 0xe000) !== 0x2000 || a === 0x2002 ||
    (a === 0x2001 && (b < 0x200 || b === 0xdb8)) ||
    (a === 0x3fff && b < 0x1000);
}
// ===== mC0de net-safety v1.0.1 END =====

/** Origin + pathname only — strips credentials, query, and fragment for history keys. */
function historyKeyFromUrl(urlString) {
  try {
    const u = new URL(String(urlString));
    u.username = "";
    u.password = "";
    u.search = "";
    u.hash = "";
    return u.toString();
  } catch {
    return String(urlString || "");
  }
}

function isLocalHostname(hostname) {
  if (!hostname) return false;
  const clean = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (clean === "localhost" || clean === "::1" || clean === "0.0.0.0") return true;
  if (net.isIP(clean)) return isPrivateIp(clean);
  return false;
}

function rejectEmbeddedCredentials(parsed) {
  if (parsed.username || parsed.password) {
    throw new Error("URLs with embedded credentials are not allowed.");
  }
}

function normalizeTargetUrl(rawInput) {
  if (typeof rawInput !== "string") {
    throw new Error("URL input must be a non-empty string.");
  }
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("Please enter a valid URL or hostname.");
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(candidate)) {
    if (candidate === "::1") candidate = "[::1]";
    const hostPart = new URL("http://" + candidate).hostname;
    const scheme = isLocalHostname(hostPart) ? "http://" : "https://";
    candidate = `${scheme}${candidate}`;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`Invalid URL format: "${trimmed}"`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported protocol "${parsed.protocol}". Use http or https.`);
  }
  if (!parsed.hostname) {
    throw new Error(`Missing hostname in URL: "${trimmed}"`);
  }
  rejectEmbeddedCredentials(parsed);
  return parsed.toString();
}

function redactUrl(urlString) {
  try {
    const u = new URL(urlString);
    const parts = [];
    let changed = false;
    for (const [key, value] of u.searchParams.entries()) {
      if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase()) || /^x-amz-/i.test(key)) {
        parts.push(`${encodeURIComponent(key)}=[REDACTED]`);
        changed = true;
      } else {
        parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(value)}`);
      }
    }
    if (!changed) return u.origin + u.pathname + u.search;
    const base = `${u.origin}${u.pathname}`;
    return parts.length ? `${base}?${parts.join("&")}` : base;
  } catch {
    return urlString;
  }
}

async function boundedLookup(host, ms) {
  let timer;
  try {
    return await Promise.race([
      dnsLookup(host,{all:false,verbatim:true}),
      new Promise((_,reject)=>{
        timer=setTimeout(()=>reject(Object.assign(new Error("Request timed out"),
          {code:"ERR_MC0DE_TIMEOUT"})),Math.max(1,Math.ceil(ms)));
      })
    ]);
  } finally { clearTimeout(timer); }
}

const PRIVATE_MESSAGE = "Refused: this address is private, local or reserved, so it was not scanned.";

async function resolveHost(hostname, { allowPrivate, remainingMs }) {
  const clean = hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(clean)) {
    if (nonPublic(clean) && !(allowPrivate && /^(127\.|::1$)/.test(clean))) {
      const err = new Error(PRIVATE_MESSAGE);
      err.code = "ERR_PRIVATE_ADDRESS";
      throw err;
    }
    return { address: clean, family: net.isIPv6(clean) ? 6 : 4 };
  }
  let result;
  try {
    result = await boundedLookup(clean,remainingMs);
  } catch (err) {
    err.code = err.code || "ENOTFOUND";
    throw err;
  }
  if (nonPublic(result.address) && !(allowPrivate && clean === "localhost" && /^(127\.|::1$)/.test(result.address))) {
    const err = new Error(PRIVATE_MESSAGE);
    err.code = "ERR_PRIVATE_ADDRESS";
    throw err;
  }
  return result;
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function fetchSingleProbe(targetUrl, options = {}) {
  const collectBody = options.collectBody !== false;
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const allowPrivate = options.allowPrivate === true;
  const maxRedirects = options.maxRedirects ?? MAX_REDIRECTS;
  const started = performance.now();
  const visitedRedirects = new Set();

  const visit = (urlString, redirectCount) =>
    new Promise((resolve, reject) => {
      let parsed;
      try {
        parsed = new URL(urlString);
        rejectEmbeddedCredentials(parsed);
      } catch (err) {
        return reject(err instanceof Error ? err : new Error(String(err)));
      }

      if (!["http:", "https:"].includes(parsed.protocol)) {
        return reject(new Error("Unsupported redirect protocol"));
      }

      const remainingMs = timeoutMs - (performance.now() - started);
      if (remainingMs <= 0) {
        const err = new Error(`Request timed out after ${timeoutMs} ms`);
        err.code = "ERR_MC0DE_TIMEOUT";
        return reject(err);
      }

      resolveHost(parsed.hostname, { allowPrivate, remainingMs })
        .then((resolved) => {
          const remainingAfterDns = timeoutMs - (performance.now() - started);
          if (remainingAfterDns <= 0) {
            const err = new Error(`Request timed out after ${timeoutMs} ms`);
            err.code = "ERR_MC0DE_TIMEOUT";
            return reject(err);
          }

          const client = parsed.protocol === "https:" ? https : http;
          const hopStart = performance.now();
          const req = client.request(
            {
              protocol: parsed.protocol,
              hostname: resolved.address,
              port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
              path: parsed.pathname + parsed.search,
              method: "GET",
              headers: {
                "User-Agent": USER_AGENT,
                Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
                "Accept-Encoding": "identity",
                Host: parsed.host,
                Connection: "close",
              },
              servername: parsed.hostname.replace(/^\[|\]$/g, ""),
              timeout: Math.max(1, Math.floor(remainingAfterDns)),
              lookup: (_hostname, _opts, cb) => {
                cb(null, resolved.address, resolved.family);
              },
            },
            (res) => {
              const headerLatencyMs = Math.round(performance.now() - hopStart);
              const statusCode = res.statusCode || 0;

              if ([301, 302, 303, 307, 308].includes(statusCode)) {
                res.resume();
                const location = res.headers.location;
                if (!location || !String(location).trim()) {
                  return reject(new Error("Redirect missing Location header"));
                }
                if (redirectCount >= maxRedirects) {
                  return reject(new Error(`Redirect limit (${maxRedirects}) exceeded`));
                }
                let nextUrl;
                try {
                  const loc = String(location).trim();
                  if (!loc || /^:\//.test(loc)) {
                    throw new Error(`Invalid redirect location: ${location}`);
                  }
                  const nextParsed = new URL(loc, parsed);
                  if (!["http:", "https:"].includes(nextParsed.protocol)) {
                    throw new Error(`Unsupported redirect protocol: ${nextParsed.protocol}`);
                  }
                  rejectEmbeddedCredentials(nextParsed);
                  nextUrl = nextParsed.toString();
                } catch (err) {
                  return reject(err instanceof Error ? err : new Error(String(err)));
                }
                if (visitedRedirects.has(nextUrl)) {
                  return reject(new Error("Redirect loop detected"));
                }
                visitedRedirects.add(nextUrl);
                return visit(nextUrl, redirectCount + 1)
                  .then((nested) => {
                    resolve({
                      ...nested,
                      headerLatencyMs: headerLatencyMs + nested.headerLatencyMs,
                      redirects: nested.redirects,
                    });
                  })
                  .catch(reject);
              }

              if (!collectBody) {
                res.resume();
                return resolve({
                  finalUrl: parsed.toString(),
                  statusCode,
                  headers: res.headers,
                  headerLatencyMs,
                  body: "",
                  byteLength: 0,
                  redirects: redirectCount,
                });
              }

              const chunks = [];
              let bytes = 0;
              let settled = false;
              const fail = (err) => {
                if (settled) return;
                settled = true;
                req.destroy();
                reject(err);
              };

              res.on("data", (chunk) => {
                bytes += chunk.length;
                if (bytes > MAX_BODY_BYTES) {
                  fail(new Error("HTML exceeds 16 MiB safety limit"));
                  return;
                }
                const rem = timeoutMs - (performance.now() - started);
                if (rem <= 0) {
                  const err = new Error(`Request timed out after ${timeoutMs} ms`);
                  err.code = "ERR_MC0DE_TIMEOUT";
                  fail(err);
                  return;
                }
                chunks.push(chunk);
              });
              res.on("aborted", () => fail(new Error("Response aborted")));
              res.on("error", fail);
              res.on("end", () => {
                if (settled) return;
                settled = true;
                const buffer = Buffer.concat(chunks);
                resolve({
                  finalUrl: parsed.toString(),
                  statusCode,
                  headers: res.headers,
                  headerLatencyMs,
                  body: buffer.toString("utf8"),
                  byteLength: buffer.length,
                  redirects: redirectCount,
                });
              });
            }
          );

          const deadline = setTimeout(() => {
            const err = new Error(`Request timed out after ${timeoutMs} ms`);
            err.code = "ERR_MC0DE_TIMEOUT";
            req.destroy(err);
          }, Math.max(1, Math.floor(remainingAfterDns)));

          req.on("timeout", () => {
            const err = new Error(`Request timed out after ${timeoutMs} ms`);
            err.code = "ERR_MC0DE_TIMEOUT";
            req.destroy(err);
          });
          req.on("close", () => clearTimeout(deadline));
          req.on("error", (err) => {
            clearTimeout(deadline);
            reject(err);
          });
          req.end();
        })
        .catch(reject);
    });

  return visit(targetUrl, 0);
}

async function fetchAveragedTarget(targetUrl, samples = 3, options = {}) {
  const count = Math.max(1, samples);
  const allowPrivate = options.allowPrivate === true;
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const primary = await fetchSingleProbe(targetUrl, {
    collectBody: true,
    allowPrivate,
    timeoutMs,
  });
  const latencies = [primary.headerLatencyMs];

  for (let i = 1; i < count; i++) {
    await sleep(120);
    try {
      const probe = await fetchSingleProbe(targetUrl, {
        collectBody: false,
        allowPrivate,
        timeoutMs,
      });
      latencies.push(probe.headerLatencyMs);
    } catch {
      // Keep successful probes if a subsequent probe fails
    }
  }

  const avgMs = Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length);
  const minMs = Math.min(...latencies);
  const maxMs = Math.max(...latencies);

  return {
    ...primary,
    latency: {
      samples: latencies.length,
      avgMs,
      minMs,
      maxMs,
      allMs: latencies,
    },
  };
}

function detectServerStack(headers) {
  const server = String(headers["server"] || "").toLowerCase();
  const poweredBy = String(headers["x-powered-by"] || "").toLowerCase();

  if (server.includes("nginx")) return "Nginx";
  if (server.includes("apache")) return "Apache";
  if (server.includes("cloudflare") || headers["cf-ray"]) return "Cloudflare (edge; origin unknown)";
  if (server.includes("vercel")) return "Vercel";
  if (server.includes("netlify")) return "Netlify";
  if (poweredBy.includes("express")) return "Node.js / Express";
  if (poweredBy.includes("php")) return "PHP (server unknown)";
  return "Generic Web Server";
}

function parseAttributes(tagString) {
  const attrs = Object.create(null);
  const attrRegex = /([a-zA-Z0-9\-_:]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let match;
  while ((match = attrRegex.exec(tagString)) !== null) {
    const key = match[1].toLowerCase();
    const val = match[2] ?? match[3] ?? match[4] ?? "";
    attrs[key] = val;
  }
  return attrs;
}

function parseHtmlSignals(html) {
  html = html.replace(/<!--[\s\S]*?-->|<(script|style|textarea)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, "");
  const titleMatch = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim() : "";

  const htmlTagMatch = html.match(/<html\b([^>]*)>/i);
  const htmlAttrs = htmlTagMatch ? parseAttributes(htmlTagMatch[1]) : {};
  const htmlLang = (htmlAttrs.lang || "").trim();

  const metaTags = html.match(/<meta\b[^>]*>/gi) || [];
  let metaDescription = "";
  let hasViewport = false;

  for (const tag of metaTags) {
    const attrs = parseAttributes(tag);
    const name = (attrs.name || "").toLowerCase();
    if (name === "description" && attrs.content) {
      metaDescription = attrs.content.trim();
    }
    if (name === "viewport" && attrs.content) {
      hasViewport = true;
    }
  }

  const h1Matches = html.match(/<h1\b[^>]*>/gi) || [];
  const imgTags = html.match(/<img\b[^>]*>/gi) || [];
  let missingAltCount = 0;

  for (const img of imgTags) {
    const attrs = parseAttributes(img);
    if (!Object.prototype.hasOwnProperty.call(attrs, "alt")) {
      missingAltCount++;
    }
  }

  return {
    title,
    titleLength: title.length,
    metaDescription,
    hasViewport,
    h1Count: h1Matches.length,
    htmlLang,
    totalImages: imgTags.length,
    missingAltCount,
  };
}

function buildFix(why, snippets) {
  return { why, snippets };
}

function evaluateAudit(response) {
  const { finalUrl, statusCode, headers, latency, byteLength, body, redirects } = response;
  const parsedUrl = new URL(finalUrl);
  const isHttps = parsedUrl.protocol === "https:";
  const stack = detectServerStack(headers);
  const displayTarget = redactUrl(finalUrl);

  // Cloudflare edge block: do not score SEO/A11Y/security from a challenge/deny page.
  if (statusCode === 403 && headers["cf-ray"]) {
    const cfRay = headers["cf-ray"];
    return {
      tool: "mC0de X-Ray",
      version: VERSION,
      target: displayTarget,
      detectedStack: stack,
      generatedAt: new Date().toISOString(),
      score: null,
      inconclusive: true,
      inconclusiveReason: "cloudflare_block",
      latency,
      payloadBytes: byteLength,
      checks: [
        {
          id: "http_status",
          category: "NETWORK",
          label: "HTTP status",
          status: "FAIL",
          detail: `403 (possible Cloudflare blocking; cf-ray present)`,
          remediation: buildFix(
            "HTTP 403 with a cf-ray header often indicates Cloudflare WAF, bot fight, or access rules blocked the request before origin. Remaining website checks were skipped so a challenge or deny page is not scored as your site.",
            {
              HTML: "<!-- Confirm the path is allowed in Cloudflare (WAF / Bot Fight / IP Access Rules), or whitelist your scanner IP if this is intentional. Then re-run mC0de X-Ray. -->",
            }
          ),
        },
      ],
    };
  }

  const html = parseHtmlSignals(body || "");
  const checks = [];

  const statusDetail = `${statusCode}`;
  const statusRemediation =
    statusCode >= 200 && statusCode < 300
      ? null
      : buildFix("Search engines and users require a 200 OK response to index and render the page reliably.", {
          HTML: "<!-- Verify the route exists and does not return 404/500 errors -->",
        });
  checks.push({
    id: "http_status",
    category: "NETWORK",
    label: "HTTP status",
    status: statusCode >= 200 && statusCode < 300 ? "PASS" : statusCode >= 300 && statusCode < 400 ? "WARN" : "FAIL",
    detail: statusDetail,
    remediation: statusRemediation,
  });

  const latStatus = latency.avgMs <= 500 ? "PASS" : latency.avgMs <= 1500 ? "WARN" : "FAIL";
  const sampleNote =
    latency.samples > 1
      ? `${latency.avgMs} ms avg (min ${latency.minMs} ms, max ${latency.maxMs} ms across ${latency.samples} runs)`
      : `${latency.avgMs} ms (1 run)`;
  checks.push({
    id: "header_latency",
    category: "NETWORK",
    label: "Header latency",
    status: latStatus,
    detail: redirects > 0 ? `${sampleNote} [includes ${redirects} redirect(s)]` : sampleNote,
    remediation:
      latStatus === "PASS"
        ? null
        : buildFix("Slow header arrival can delay rendering. Investigate server processing, caching and redirects; compression primarily reduces transfer size.", {
            Nginx: "gzip on;\ngzip_types text/plain text/css application/json application/javascript;",
            "Apache / LiteSpeed (.htaccess)": "AddOutputFilterByType DEFLATE text/html text/plain text/css application/javascript",
          }),
  });

  const kib = (byteLength / 1024).toFixed(2);
  const payloadStatus = byteLength <= 250 * 1024 ? "PASS" : byteLength <= 1024 * 1024 ? "WARN" : "FAIL";
  checks.push({
    id: "html_payload",
    category: "NETWORK",
    label: "HTML payload",
    status: payloadStatus,
    detail: `${kib} KiB`,
    remediation:
      payloadStatus === "PASS"
        ? null
        : buildFix("Large HTML documents increase download and DOM parsing time on mobile networks.", {
            HTML: "<!-- Move inline <style> and <script> blocks into external cached files -->",
          }),
  });

  let titleStatus = "PASS";
  let titleDetail = `${html.titleLength} chars; 15-65 is a SERP readability guideline`;
  if (!html.title) {
    titleStatus = "FAIL";
    titleDetail = "Missing <title> tag";
  } else if (html.titleLength < 15 || html.titleLength > 65) {
    titleStatus = "WARN";
  }
  checks.push({
    id: "seo_title",
    category: "SEO",
    label: "Page title",
    status: titleStatus,
    detail: titleDetail,
    remediation:
      titleStatus === "PASS"
        ? null
        : buildFix("15–65 characters is a readability guideline, not a guarantee against search-result truncation.", {
            HTML: "<head>\n  <title>Your Descriptive Page Title (15-65 Characters)</title>\n</head>",
          }),
  });

  checks.push({
    id: "seo_description",
    category: "SEO",
    label: "Meta description",
    status: html.metaDescription ? "PASS" : "WARN",
    detail: html.metaDescription ? `Present (${html.metaDescription.length} chars)` : "Missing",
    remediation: html.metaDescription
      ? null
      : buildFix("A meta description summarizes your page for search engine snippets and improves click-through rates.", {
          HTML: '<meta name="description" content="Concise 120-160 character summary of this page.">',
        }),
  });

  const h1Status = html.h1Count === 1 ? "PASS" : "WARN";
  checks.push({
    id: "seo_h1",
    category: "SEO",
    label: "H1 heading",
    status: h1Status,
    detail: html.h1Count === 1 ? "1 found" : `${html.h1Count} found (recommend exactly 1)`,
    remediation:
      h1Status === "PASS"
        ? null
        : buildFix("Using a single primary <h1> establishes clear semantic hierarchy for search engines and screen readers.", {
            HTML: "<h1>Main Page Heading</h1>",
          }),
  });

  checks.push({
    id: "seo_viewport",
    category: "SEO",
    label: "Mobile viewport",
    status: html.hasViewport ? "PASS" : "FAIL",
    detail: html.hasViewport ? "Present" : "Missing",
    remediation: html.hasViewport
      ? null
      : buildFix("Without a viewport meta tag, mobile browsers render pages at desktop width and zoom out.", {
          HTML: '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
        }),
  });

  checks.push({
    id: "a11y_lang",
    category: "A11Y",
    label: "HTML language",
    status: html.htmlLang ? "PASS" : "WARN",
    detail: html.htmlLang ? "Present" : "Missing lang attribute on <html>",
    remediation: html.htmlLang
      ? null
      : buildFix("Declaring lang on <html> lets screen readers select the proper voice profile and pronunciation.", {
          HTML: '<html lang="en">',
        }),
  });

  const altStatus = html.missingAltCount === 0 ? "PASS" : "WARN";
  checks.push({
    id: "a11y_img_alt",
    category: "A11Y",
    label: "Image alt attributes",
    status: altStatus,
    detail: `${html.missingAltCount}/${html.totalImages} missing`,
    remediation:
      altStatus === "PASS"
        ? null
        : buildFix("Every <img> needs descriptive alt text (or alt=\"\" for purely decorative images) for assistive technology.", {
            HTML: '<img src="diagram.png" alt="Architecture overview diagram">\n<!-- Or for decorative images: -->\n<img src="divider.svg" alt="">',
          }),
  });

  const csp = headers["content-security-policy"];
  const cspValid = Boolean(csp && csp.trim().length > 0 && csp.trim() !== "*" && /(?:^|;)\s*(?:default-src|script-src|object-src|frame-ancestors)\s+(?!\*\s*(?:;|$))[^;]+/i.test(csp));
  checks.push({
    id: "sec_csp",
    category: "SECURITY",
    label: "Content-Security-Policy",
    status: cspValid ? "PASS" : "WARN",
    detail: cspValid ? "Present" : "Missing or overly permissive",
    remediation: cspValid
      ? null
      : buildFix("CSP can mitigate XSS. Start with Report-Only, review violation reports, then enforce with Content-Security-Policy once tuned.", {
          Nginx: `add_header Content-Security-Policy-Report-Only "default-src 'self'; img-src 'self' https: data:; script-src 'self'; style-src 'self' 'unsafe-inline';" always;`,
          "Apache / LiteSpeed (.htaccess)": `Header always set Content-Security-Policy-Report-Only "default-src 'self'; img-src 'self' https: data:; script-src 'self'; style-src 'self' 'unsafe-inline';"`,
        }),
  });

  const xfo = String(headers["x-frame-options"] || "").toUpperCase();
  const xfoValid = xfo === "DENY" || xfo === "SAMEORIGIN";
  checks.push({
    id: "sec_xfo",
    category: "SECURITY",
    label: "X-Frame-Options",
    status: xfoValid ? "PASS" : "WARN",
    detail: xfo ? "Present" : "Missing",
    remediation: xfoValid
      ? null
      : buildFix("X-Frame-Options prevents attackers from embedding your site inside a hidden iframe (clickjacking).", {
          Nginx: `add_header X-Frame-Options "SAMEORIGIN" always;`,
          "Apache / LiteSpeed (.htaccess)": `Header always set X-Frame-Options "SAMEORIGIN"`,
        }),
  });

  const xcto = String(headers["x-content-type-options"] || "").toLowerCase();
  const xctoValid = xcto === "nosniff";
  checks.push({
    id: "sec_xcto",
    category: "SECURITY",
    label: "X-Content-Type-Options",
    status: xctoValid ? "PASS" : "WARN",
    detail: xcto ? "Present" : "Missing",
    remediation: xctoValid
      ? null
      : buildFix("Setting nosniff stops browsers from MIME-sniffing files away from their declared Content-Type.", {
          Nginx: `add_header X-Content-Type-Options "nosniff" always;`,
          "Apache / LiteSpeed (.htaccess)": `Header always set X-Content-Type-Options "nosniff"`,
        }),
  });

  const hsts = headers["strict-transport-security"];
  if (!isHttps) {
    checks.push({
      id: "sec_hsts",
      category: "SECURITY",
      label: "HSTS",
      status: "SKIP",
      detail: "Skipped (HTTP target)",
      remediation: null,
    });
  } else {
    const hstsValid = Boolean(hsts && /(?:^|;)\s*max-age\s*=\s*[1-9]\d*(?:\s*;|\s*$)/i.test(hsts));
    checks.push({
      id: "sec_hsts",
      category: "SECURITY",
      label: "HSTS",
      status: hstsValid ? "PASS" : "WARN",
      detail: hstsValid ? "Present" : "Missing",
      remediation: hstsValid
        ? null
        : buildFix("HSTS instructs browsers to only connect over HTTPS, preventing protocol downgrade attacks.", {
            Nginx: `add_header Strict-Transport-Security "max-age=31536000" always;`,
            "Apache / LiteSpeed (.htaccess)": `Header always set Strict-Transport-Security "max-age=31536000"`,
          }),
    });
  }

  let earned = 0;
  let activeCount = 0;
  for (const c of checks) {
    if (c.status === "SKIP") continue;
    activeCount++;
    if (c.status === "PASS") earned += 1.0;
    else if (c.status === "WARN") earned += 0.5;
  }

  const score = activeCount > 0 ? Math.round((earned / activeCount) * 100) : 0;

  return {
    tool: "mC0de X-Ray",
    version: VERSION,
    target: displayTarget,
    detectedStack: stack,
    generatedAt: new Date().toISOString(),
    score,
    inconclusive: false,
    inconclusiveReason: null,
    latency,
    payloadBytes: byteLength,
    checks,
  };
}

function exitCodeForReport(report) {
  if (!report || !Array.isArray(report.checks)) return 1;
  if (report.inconclusive) return 2;
  const hasFail = report.checks.some((c) => c.status === "FAIL");
  return hasFail ? 2 : 0;
}

function formatScoreDisplay(report) {
  if (report && report.inconclusive) return "Inconclusive";
  if (report && typeof report.score === "number") return `${report.score}/100`;
  return "n/a";
}

function sanitizeHistoryEntry(entry) {
  if (!entry || typeof entry !== "object") return null;
  const target = historyKeyFromUrl(entry.target);
  return { ...entry, target };
}

function loadHistory(historyPath = HISTORY_FILE) {
  const entries = [];
  const dir = path.dirname(historyPath);
  const prefix = path.basename(historyPath) + ".snapshot-";
  try {
    const recent = fs.readdirSync(dir).filter(n => n.startsWith(prefix)).sort().reverse().slice(0, MAX_HISTORY_ENTRIES);
    for (const file of [...recent.map(n => path.join(dir,n)), historyPath]) {
      if (entries.length >= MAX_HISTORY_ENTRIES) break;
      try {
        if (!fs.lstatSync(file).isFile()) continue;
        const rows = JSON.parse(fs.readFileSync(file, "utf8"));
        if (Array.isArray(rows)) entries.push(...rows.slice(0, MAX_HISTORY_ENTRIES).map(sanitizeHistoryEntry).filter(Boolean));
      } catch { /* Ignore incomplete snapshots. */ }
    }
  } catch { return []; }
  return entries.slice(0, MAX_HISTORY_ENTRIES);
}

function saveToHistory(report, historyPath = HISTORY_FILE) {
  try {
    const dir = path.dirname(historyPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    const snapshot = {
      target: historyKeyFromUrl(report.target),
      generatedAt: report.generatedAt,
      score: report.inconclusive ? null : report.score,
      inconclusive: Boolean(report.inconclusive),
      avgLatencyMs: report.latency.avgMs,
      checks: report.checks.map((c) => ({ id: c.id, label: c.label, status: c.status })),
    };
    const dest = fs.existsSync(historyPath)
      ? historyPath + ".snapshot-" + Date.now() + "-" + require("crypto").randomUUID()
      : historyPath;
    fs.writeFileSync(dest, JSON.stringify([snapshot]), {flag:"wx",mode:0o600});
    return true;
  } catch {
    return false;
  }
}

function compareWithPrevious(currentReport, historyList) {
  const key = historyKeyFromUrl(currentReport.target);
  const prev = historyList.find((item) => historyKeyFromUrl(item.target) === key);
  if (!prev) return null;

  const scoreDelta =
    typeof currentReport.score === "number" && typeof prev.score === "number"
      ? currentReport.score - prev.score
      : null;
  const latencyDelta = currentReport.latency.avgMs - prev.avgLatencyMs;
  const prevMap = new Map((prev.checks || []).map((c) => [c.id, c.status]));
  const statusChanges = [];

  for (const c of currentReport.checks) {
    const oldStatus = prevMap.get(c.id);
    if (oldStatus && oldStatus !== c.status) {
      statusChanges.push({
        id: c.id,
        label: c.label,
        from: oldStatus,
        to: c.status,
      });
    }
  }

  return {
    previousTimestamp: prev.generatedAt,
    previousScore: prev.score,
    scoreDelta,
    previousLatencyMs: prev.avgLatencyMs,
    latencyDelta,
    statusChanges,
  };
}

function formatStatusBadge(status, useColor) {
  if (status === "PASS") return colorize("[PASS]", ANSI.green + ANSI.bold, useColor);
  if (status === "WARN") return colorize("[WARN]", ANSI.yellow + ANSI.bold, useColor);
  if (status === "FAIL") return colorize("[FAIL]", ANSI.red + ANSI.bold, useColor);
  return colorize("[SKIP]", ANSI.dim, useColor);
}

function formatTextReport(report, diff = null, useColor = false) {
  const lines = [];
  lines.push(`mC0de X-Ray v${report.version}`);
  lines.push(`Target: ${redactUrl(report.target)}`);
  lines.push(`Stack:  ${report.detectedStack}`);
  lines.push(`Date:   ${report.generatedAt}`);

  if (report.inconclusive) {
    lines.push(
      colorize(
        "Score:  Inconclusive (possible Cloudflare blocking — remaining checks skipped)",
        ANSI.yellow + ANSI.bold,
        useColor
      )
    );
  } else {
    let scoreLine = `Score:  ${formatScoreDisplay(report)}`;
    if (diff && typeof diff.scoreDelta === "number") {
      const sign = diff.scoreDelta > 0 ? "+" : "";
      const deltaStr = `(${sign}${diff.scoreDelta} vs ${diff.previousTimestamp.slice(0, 10)})`;
      scoreLine += ` ${colorize(deltaStr, diff.scoreDelta >= 0 ? ANSI.green : ANSI.red, useColor)}`;
    }
    lines.push(scoreLine);
  }

  if (diff && !report.inconclusive) {
    const latSign = diff.latencyDelta > 0 ? "+" : "";
    lines.push(
      colorize(
        `Diff:   Latency ${latSign}${diff.latencyDelta} ms | ${diff.statusChanges.length} check status change(s)`,
        ANSI.cyan,
        useColor
      )
    );
    for (const ch of diff.statusChanges) {
      lines.push(`        * ${ch.label}: ${ch.from} -> ${ch.to}`);
    }
  }

  lines.push("");
  for (const c of report.checks) {
    const badge = formatStatusBadge(c.status, useColor);
    const cat = c.category.padEnd(8, " ");
    lines.push(`${badge} ${cat} | ${c.label}: ${c.detail}`);
  }
  if (report.inconclusive) {
    lines.push("");
    lines.push(
      colorize(
        "Audit inconclusive: SEO, accessibility, payload, and security-header checks were not run against this response.",
        ANSI.dim,
        useColor
      )
    );
  }

  const actionable = report.checks.filter((c) => c.remediation);
  if (actionable.length > 0) {
    lines.push("");
    lines.push(colorize("=== RECOMMENDED FIXES & COPY-READY SNIPPETS ===", ANSI.bold + ANSI.cyan, useColor));
    for (const item of actionable) {
      lines.push("");
      lines.push(colorize(`[${item.status}] ${item.label}`, ANSI.bold, useColor));
      lines.push(`Why: ${item.remediation.why}`);
      for (const [env, code] of Object.entries(item.remediation.snippets)) {
        lines.push(`--- ${env} ---`);
        lines.push(code);
      }
    }
  }

  return lines.join("\n");
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function csvEscape(value) {
  const s = String(value ?? "");
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

function csvProtect(value) {
  let s = String(value ?? "");
  if (/^[=+\-@]/.test(s) || s.startsWith("\t")) {
    s = `'${s}`;
  }
  return csvEscape(s);
}

function formatCsvReport(report, diff = null) {
  const header = [
    "Check ID",
    "Category",
    "Label",
    "Status",
    "Detail",
    "Target",
    "Score",
    "Inconclusive",
    "Avg Latency ms",
    "Score Delta",
  ];
  const lines = [header.join(",")];
  const scoreDelta = diff && typeof diff.scoreDelta === "number" ? diff.scoreDelta : "";
  const scoreCell = report.inconclusive ? "inconclusive" : report.score;
  for (const c of report.checks) {
    lines.push(
      [
        csvProtect(c.id),
        csvProtect(c.category),
        csvProtect(c.label),
        csvProtect(c.status),
        csvProtect(c.detail),
        csvProtect(redactUrl(report.target)),
        csvProtect(scoreCell),
        csvProtect(report.inconclusive ? "yes" : "no"),
        csvProtect(report.latency && report.latency.avgMs),
        csvProtect(scoreDelta),
      ].join(",")
    );
  }
  return lines.join("\n") + "\n";
}

function formatHtmlReport(report, diff = null) {
  const inconclusive = Boolean(report.inconclusive);
  const scoreColor = inconclusive
    ? "#eab308"
    : report.score >= 85
      ? "#22c55e"
      : report.score >= 60
        ? "#eab308"
        : "#ef4444";
  const scoreLabel = inconclusive ? "Inconclusive" : `${report.score}/100`;
  const displayTarget = redactUrl(report.target);
  const rowsHtml = report.checks
    .map((c) => {
      const badgeClass = c.status.toLowerCase();
      return `<tr>
        <td><span class="badge ${badgeClass}">${escapeHtml(c.status)}</span></td>
        <td class="cat">${escapeHtml(c.category)}</td>
        <td><strong>${escapeHtml(c.label)}</strong></td>
        <td>${escapeHtml(c.detail)}</td>
      </tr>`;
    })
    .join("\n");

  const fixes = report.checks.filter((c) => c.remediation);
  const fixesHtml = inconclusive
    ? `<p class="empty">Audit inconclusive because of possible Cloudflare blocking. Remaining website checks were skipped so a deny/challenge page is not scored as your site.</p>` +
      (fixes.length
        ? fixes
            .map((item) => {
              const blocks = Object.entries(item.remediation.snippets)
                .map(
                  ([env, code]) => `
                <div class="snippet-box">
                  <div class="snippet-head">
                    <span>${escapeHtml(env)}</span>
                    <button type="button" onclick="copyCode(this)">Copy</button>
                  </div>
                  <pre><code>${escapeHtml(code)}</code></pre>
                </div>`
                )
                .join("\n");
              return `
            <div class="fix-card">
              <h3><span class="badge ${item.status.toLowerCase()}">${escapeHtml(item.status)}</span> ${escapeHtml(item.label)}</h3>
              <p class="why">${escapeHtml(item.remediation.why)}</p>
              ${blocks}
            </div>`;
            })
            .join("\n")
        : "")
    : fixes.length === 0
      ? `<p class="empty">All active baseline checks passed. Further review may still be needed.</p>`
      : fixes
          .map((item) => {
            const blocks = Object.entries(item.remediation.snippets)
              .map(
                ([env, code]) => `
                <div class="snippet-box">
                  <div class="snippet-head">
                    <span>${escapeHtml(env)}</span>
                    <button type="button" onclick="copyCode(this)">Copy</button>
                  </div>
                  <pre><code>${escapeHtml(code)}</code></pre>
                </div>`
              )
              .join("\n");
            return `
            <div class="fix-card">
              <h3><span class="badge ${item.status.toLowerCase()}">${escapeHtml(item.status)}</span> ${escapeHtml(item.label)}</h3>
              <p class="why">${escapeHtml(item.remediation.why)}</p>
              ${blocks}
            </div>`;
          })
          .join("\n");

  const diffBanner =
    diff && !inconclusive
      ? `<div class="diff-banner">
        <strong>Before / After Comparison:</strong>
        Score ${typeof diff.scoreDelta === "number" ? `${diff.scoreDelta >= 0 ? "+" : ""}${diff.scoreDelta} pts` : "n/a"} |
        Latency ${diff.latencyDelta >= 0 ? "+" : ""}${diff.latencyDelta} ms |
        ${diff.statusChanges.length} status change(s) vs ${escapeHtml(diff.previousTimestamp)}
      </div>`
      : inconclusive
        ? `<div class="diff-banner">Audit inconclusive — possible Cloudflare blocking (cf-ray). Website score not computed.</div>`
        : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>mC0de X-Ray Report — ${escapeHtml(displayTarget)}</title>
  <style>
    :root { --bg: #0b0f14; --card: #121821; --border: #1f2937; --text: #e5e7eb; --muted: #9ca3af; --green: #22c55e; --yellow: #eab308; --red: #ef4444; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: var(--bg); color: var(--text); padding: 2rem 1rem; }
    .wrap { max-width: 920px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.5rem; margin-bottom: 1.25rem; }
    h1 { margin: 0 0 0.4rem 0; font-size: 1.35rem; color: var(--green); }
    .meta { color: var(--muted); font-size: 0.85rem; line-height: 1.5; }
    .score-ring { font-size: 2rem; font-weight: 700; color: ${scoreColor}; border: 2px solid ${scoreColor}; border-radius: 10px; padding: 0.6rem 1.1rem; }
    .diff-banner { background: #0f291e; border: 1px solid #166534; color: #bbf7d0; padding: 0.85rem 1rem; border-radius: 8px; margin-bottom: 1.25rem; font-size: 0.85rem; }
    table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; margin-bottom: 1.5rem; }
    th, td { text-align: left; padding: 0.75rem 1rem; border-bottom: 1px solid var(--border); font-size: 0.88rem; }
    th { background: #161e29; color: var(--muted); text-transform: uppercase; font-size: 0.75rem; }
    .badge { padding: 0.2rem 0.5rem; border-radius: 4px; font-weight: 700; font-size: 0.75rem; }
    .badge.pass { background: rgba(34,197,94,0.15); color: var(--green); }
    .badge.warn { background: rgba(234,179,8,0.15); color: var(--yellow); }
    .badge.fail { background: rgba(239,68,68,0.15); color: var(--red); }
    .badge.skip { background: rgba(156,163,175,0.15); color: var(--muted); }
    .fix-card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; margin-bottom: 1rem; }
    .fix-card h3 { margin: 0 0 0.5rem 0; font-size: 1rem; }
    .why { color: var(--muted); font-size: 0.88rem; margin: 0 0 0.9rem 0; }
    .snippet-box { background: #090d12; border: 1px solid var(--border); border-radius: 6px; margin-bottom: 0.65rem; overflow: hidden; }
    .snippet-head { display: flex; justify-content: space-between; align-items: center; background: #161e29; padding: 0.35rem 0.75rem; font-size: 0.78rem; color: var(--muted); }
    .snippet-head button { background: #1f2937; color: var(--text); border: 1px solid #374151; border-radius: 4px; padding: 0.2rem 0.55rem; cursor: pointer; font-family: inherit; font-size: 0.75rem; }
    .snippet-head button:hover { border-color: var(--green); color: var(--green); }
    pre { margin: 0; padding: 0.85rem; overflow-x: auto; font-size: 0.82rem; color: #d1fae5; }
    footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 2rem; }
    footer a { color: var(--green); text-decoration: none; }
    footer a:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>&gt;_ mC0de X-Ray v${escapeHtml(report.version)}</h1>
        <div class="meta">
          Target: <strong>${escapeHtml(displayTarget)}</strong><br>
          Detected Stack: ${escapeHtml(report.detectedStack)} | Generated: ${escapeHtml(report.generatedAt)}
        </div>
      </div>
      <div class="score-ring">${escapeHtml(scoreLabel)}</div>
    </header>
    ${diffBanner}
    <table>
      <thead>
        <tr><th>Status</th><th>Category</th><th>Check</th><th>Details</th></tr>
      </thead>
      <tbody>
        ${rowsHtml}
      </tbody>
    </table>
    <h2>Recommended Fixes &amp; Copy-Ready Solutions</h2>
    ${fixesHtml}
    <footer>Generated locally by mC0de X-Ray — Free Developer Tools at <a href="https://mc0de.com/">mC0de.com</a></footer>
  </div>
  <script>
    function copyCode(btn) {
      const code = btn.closest('.snippet-box').querySelector('code').innerText;
      if (!navigator.clipboard) { btn.textContent = "Select code manually"; return; }
      navigator.clipboard.writeText(code).then(() => {
        btn.textContent = 'Copied!';
        setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
      }).catch(() => { btn.textContent = 'Select code manually'; });
    }
  </script>
</body>
</html>`;
}

function buildReportFilename(targetUrl, ext) {
  let safeHost = "site";
  try {
    safeHost = new URL(targetUrl).hostname.replace(/[^a-zA-Z0-9.-]/g, "_");
  } catch {
    /* keep */
  }
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  return `mc0de-xray-${safeHost}-${stamp}.${ext}`;
}

function normalizeExportMode(mode) {
  const m = String(mode || "").trim().toLowerCase();
  if (["t", "txt", "text"].includes(m)) return "t";
  if (["j", "json"].includes(m)) return "j";
  if (["h", "html"].includes(m)) return "h";
  if (["c", "csv"].includes(m)) return "c";
  if (["a", "all"].includes(m)) return "a";
  return null;
}

function exportReports(report, diff, mode, outDir = process.cwd()) {
  const saved = [];
  const normalized = normalizeExportMode(mode);
  if (!normalized) {
    return { ok: false, error: `Unsupported export mode: ${mode}` };
  }
  try {
    if (!fs.existsSync(outDir)) fs.mkdirSync(outDir, { recursive: true });
    if (normalized === "t" || normalized === "a") {
      const file = path.join(outDir, buildReportFilename(report.target, "txt"));
      fs.writeFileSync(file, formatTextReport(report, diff, false), {flag:"wx",mode:0o600});
      saved.push(file);
    }
    if (normalized === "j" || normalized === "a") {
      const file = path.join(outDir, buildReportFilename(report.target, "json"));
      fs.writeFileSync(file, JSON.stringify({ ...report, comparison: diff }, null, 2), {flag:"wx",mode:0o600});
      saved.push(file);
    }
    if (normalized === "h" || normalized === "a") {
      const file = path.join(outDir, buildReportFilename(report.target, "html"));
      fs.writeFileSync(file, formatHtmlReport(report, diff), {flag:"wx",mode:0o600});
      saved.push(file);
    }
    if (normalized === "c" || normalized === "a") {
      const file = path.join(outDir, buildReportFilename(report.target, "csv"));
      fs.writeFileSync(file, formatCsvReport(report, diff), {flag:"wx",mode:0o600});
      saved.push(file);
    }
    return { ok: true, files: saved };
  } catch (err) {
    return { ok: false, error: "Operation failed" };
  }
}

function printHistorySummary(history, useColor = true) {
  if (history.length === 0) {
    console.log(colorize("No local scan history found yet.", ANSI.dim, useColor));
    return;
  }
  console.log(colorize(`\nRecent Scans (${Math.min(history.length, 10)} of ${history.length}):`, ANSI.bold, useColor));
  for (const entry of history.slice(0, 10)) {
    const scoreLabel =
      entry.score === null || entry.score === undefined
        ? " n/a"
        : `${String(entry.score).padStart(3, " ")}/100`;
    console.log(
      `  ${entry.generatedAt.slice(0, 19).replace("T", " ")} | ${scoreLabel} | ${String(entry.avgLatencyMs).padStart(4, " ")} ms | ${redactUrl(entry.target)}`
    );
  }
  console.log("");
}

function printHelp() {
  console.log(`mC0de X-Ray v${VERSION}

Usage:
  node mc0de-xray.cjs [url] [options]
  node mc0de-xray.cjs                 Interactive mode
  node mc0de-xray.cjs --history       Show recent local scans
  node mc0de-xray.cjs --version

Options:
  --fast           Single probe instead of 3-sample average
  --json           JSON on stdout only (no banner/progress)
  --export <mode>  Write report: txt|json|html|csv|all
  --out <dir>      Export directory (default: cwd)
  --history        Print recent history
  -h, --help       Show help
  -v, --version    Print version

Exit codes:
  0  Completed without FAIL checks
  1  Invalid arguments or fatal scan/export error
  2  FAIL findings, or inconclusive Cloudflare-blocked audit
`);
}

function parseArgs(argv) {
  const flags = {
    json: false,
    fast: false,
    history: false,
    help: false,
    version: false,
    exportMode: null,
    outDir: process.cwd(),
    positional: [],
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") flags.json = true;
    else if (a === "--fast") flags.fast = true;
    else if (a === "--history") flags.history = true;
    else if (a === "--help" || a === "-h") flags.help = true;
    else if (a === "--version" || a === "-v") flags.version = true;
    else if (a === "--export") {
      const val = argv[++i];
      if (!val || val.startsWith("--")) throw new Error("--export requires a mode (txt|json|html|csv|all)");
      const mode = normalizeExportMode(val);
      if (!mode) throw new Error(`Unsupported export mode: ${val}`);
      flags.exportMode = mode;
    } else if (a.startsWith("--export=")) {
      const val = a.slice("--export=".length);
      const mode = normalizeExportMode(val);
      if (!mode) throw new Error(`Unsupported export mode: ${val}`);
      flags.exportMode = mode;
    } else if (a === "--out") {
      const val = argv[++i];
      if (!val || val.startsWith("--")) throw new Error("--out requires a directory path");
      flags.outDir = val;
    } else if (a.startsWith("--out=")) {
      flags.outDir = a.slice("--out=".length);
    } else if (a.startsWith("-")) {
      throw new Error(`Unknown option: ${a}`);
    } else {
      flags.positional.push(a);
    }
  }

  if (flags.positional.length > 1) {
    throw new Error(`Unexpected extra arguments: ${flags.positional.slice(1).join(" ")}`);
  }

  return flags;
}

async function runAudit(rawTarget, options = {}) {
  const samples = options.fast ? 1 : 3;
  const normalizedUrl = normalizeTargetUrl(rawTarget);
  const parsed = new URL(normalizedUrl);
  const allowPrivate = isLocalHostname(parsed.hostname);
  const response = await fetchAveragedTarget(normalizedUrl, samples, {
    allowPrivate,
    timeoutMs: options.timeoutMs ?? REQUEST_TIMEOUT_MS,
  });
  const report = evaluateAudit(response);
  const history = loadHistory(options.historyPath);
  const diff = compareWithPrevious(report, history);
  saveToHistory(report, options.historyPath);
  return { report, diff };
}

async function interactiveLoop() {
  const useColor = Boolean(process.stdout.isTTY);
  printBanner(useColor);

  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });

  const ask = (prompt) => new Promise((resolve) => rl.question(prompt, resolve));

  while (true) {
    const input = (await ask("URL (or 'history', 'q' to quit): ")).trim();
    if (!input || input.toLowerCase() === "q" || input.toLowerCase() === "quit") {
      break;
    }
    if (input.toLowerCase() === "history") {
      printHistorySummary(loadHistory(), useColor);
      continue;
    }

    try {
      normalizeTargetUrl(input);
      console.log(colorize("Running 3-probe diagnostic scan...", ANSI.dim, useColor));
      const { report, diff } = await runAudit(input, { fast: false });
      console.log("");
      console.log(formatTextReport(report, diff, useColor));
      console.log("");

      const saveAns = (
        await ask("Save report? [t]xt / [j]son / [h]tml / [c]sv / [a]ll / Enter to skip: ")
      )
        .trim()
        .toLowerCase();

      if (saveAns) {
        const mode = normalizeExportMode(saveAns);
        if (!mode) {
          console.error(colorize(`[SAVE ERROR] Unsupported export mode: ${saveAns}`, ANSI.red, useColor));
        } else {
          const res = exportReports(report, diff, mode);
          if (res.ok) {
            console.log(colorize(`Report saved`, ANSI.green, useColor));
          } else {
            console.error(colorize(`[SAVE ERROR] Could not write report: ${res.error}`, ANSI.red, useColor));
          }
        }
      }
      console.log("");
    } catch (err) {
      if (err.code === "ERR_PRIVATE_ADDRESS") console.error(PRIVATE_MESSAGE);
      else console.error(colorize(`[SCAN ERROR] Operation failed`, ANSI.red, useColor));
      console.log("");
    }
  }

  rl.close();
}

async function main() {
  let flags;
  try {
    flags = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Operation failed\n`);
    process.exit(1);
  }

  if (flags.help) {
    printHelp();
    return;
  }

  if (flags.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }

  if (flags.history) {
    const history = loadHistory();
    if (flags.json) {
      process.stdout.write(JSON.stringify(history, null, 2) + "\n");
    } else {
      printHistorySummary(history, Boolean(process.stdout.isTTY));
    }
    return;
  }

  if (flags.positional.length === 0) {
    if (flags.json || flags.exportMode) {
      process.stderr.write("URL argument required with --json/--export\n");
      process.exit(1);
    }
    await interactiveLoop();
    return;
  }

  const targetArg = flags.positional[0];
  try {
    const { report, diff } = await runAudit(targetArg, { fast: flags.fast });
    if (flags.exportMode) {
      const res = exportReports(report, diff, flags.exportMode, flags.outDir);
      if (!res.ok) {
        if (flags.json) {
          process.stderr.write(JSON.stringify({ error: res.error }) + "\n");
        } else {
          console.error(`[SAVE ERROR] ${res.error}`);
        }
        process.exit(1);
      }
      if (!flags.json) {
        console.error(`Report saved`);
      }
    }

    if (flags.json) {
      process.stdout.write(JSON.stringify({ ...report, comparison: diff }, null, 2) + "\n");
    } else if (!flags.exportMode || process.stdout.isTTY) {
      const useColor = Boolean(process.stdout.isTTY);
      if (!flags.exportMode) {
        printBanner(useColor);
        console.log(formatTextReport(report, diff, useColor));
      }
    }

    process.exitCode = exitCodeForReport(report);
  } catch (err) {
    if (err.code === "ERR_PRIVATE_ADDRESS") {
      console.error(flags.json ? JSON.stringify({error:"PRIVATE_ADDRESS",message:PRIVATE_MESSAGE}) : PRIVATE_MESSAGE);
    } else if (flags.json) {
      process.stderr.write(JSON.stringify({ error: "Operation failed" }) + "\n");
    } else {
      console.error(`[SCAN ERROR] Operation failed`);
    }
    process.exit(1);
  }
}

if (require.main === module || !module.parent) {
  main();
}

module.exports = {
  VERSION,
  ASCII_BANNER,
  normalizeTargetUrl,
  isLocalHostname,
  isPrivateIp,
  expandIpv6Hextets,
  historyKeyFromUrl,
  sanitizeHistoryEntry,
  loadHistory,
  saveToHistory,
  redactUrl,
  rejectEmbeddedCredentials,
  parseHtmlSignals,
  evaluateAudit,
  compareWithPrevious,
  formatTextReport,
  formatHtmlReport,
  formatCsvReport,
  formatScoreDisplay,
  exportReports,
  normalizeExportMode,
  exitCodeForReport,
  parseArgs,
  runAudit,
  fetchSingleProbe,
};
