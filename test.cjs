"use strict";

const assert = require("assert");
const http = require("http");
const fs = require("fs");
const path = require("path");
const os = require("os");
const { spawn, spawnSync } = require("child_process");
const xray = require("./mc0de-xray.cjs");

function makeServer(handler) {
  const server = http.createServer(handler);
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, port: server.address().port });
    });
  });
}

function spawnNodeAsync(args, { timeoutMs = 15000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { encoding: "utf8" });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`spawn timed out after ${timeoutMs} ms`));
    }, timeoutMs);
    child.stdout.on("data", (d) => {
      stdout += d;
    });
    child.stderr.on("data", (d) => {
      stderr += d;
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

// Exercise the exact shipped block without adding a public module export.
function checkNetSafety101() {
  const source = require("fs").readFileSync(require("path").join(__dirname,require("./package.json").main),"utf8");
  const start = "// ===== mC0de net-safety v1.0.1 START =====";
  const end = "// ===== mC0de net-safety v1.0.1 END =====";
  const left=source.indexOf(start), right=source.indexOf(end);
  assert(left>=0 && right>left);
  assert.strictEqual(source.split("function nonPublic(").length,2);
  const block=source.slice(left,right+end.length);
  assert.strictEqual(require("crypto").createHash("sha256").update(block).digest("hex"),"364038ac570d343f955b98bec13df8f6b102a82d44c4b7f318ee25f6f5e387b9");
  const blocked=require("vm").runInNewContext(block+"\nnonPublic",{net:require("net")});
  for(const ip of ["127.0.0.1","::1","10.0.0.1","192.168.1.1","169.254.169.254","::7f00:1","::ffff:127.0.0.1",
    "100.64.0.1","fc00::1","fe80::1","198.18.0.1","192.0.2.1","198.51.100.7","203.0.113.5","224.0.0.1",
    "240.0.0.1","255.255.255.255","0.0.0.0","2001:db8::1","ff02::1","64:ff9b::7f00:1"]){
    assert.strictEqual(blocked(ip),true,ip);
  }
  for(const ip of ["8.8.8.8","1.1.1.1","142.250.72.14","2606:4700::1111"])assert.strictEqual(blocked(ip),false,ip);
}

async function runTests() {
  checkNetSafety101();
  // 1. Banner is a single String.raw result with preserved backslashes + backtick
  assert.ok(xray.ASCII_BANNER.includes("|/ _` |/ _ \\"));
  assert.ok(xray.ASCII_BANNER.includes("\\___"));
  assert.ok(!xray.ASCII_BANNER.includes('` + "`"'));
  assert.strictEqual(xray.VERSION, "1.2.6");

  // 2. URL Normalization & RFC 1918 / IPv6
  assert.strictEqual(xray.normalizeTargetUrl("mc0de.com"), "https://mc0de.com/");
  assert.strictEqual(xray.normalizeTargetUrl("localhost:3000"), "http://localhost:3000/");
  assert.strictEqual(xray.normalizeTargetUrl("172.20.10.5:8080"), "http://172.20.10.5:8080/");
  assert.strictEqual(xray.normalizeTargetUrl("[::1]:5000"), "http://[::1]:5000/");
  assert.ok(xray.isPrivateIp("127.0.0.1"));
  assert.ok(xray.isPrivateIp("169.254.1.1"));
  assert.ok(xray.isPrivateIp("::1"));
  assert.ok(xray.isPrivateIp("::"));
  assert.ok(xray.isPrivateIp("::ffff:127.0.0.1"));
  assert.ok(xray.isPrivateIp("::ffff:7f00:1")); // hex IPv4-mapped loopback
  assert.ok(xray.isPrivateIp("::ffff:a00:1")); // 10.0.0.1
  assert.ok(xray.isPrivateIp("fe80::1"));
  assert.ok(xray.isPrivateIp("feb0::1")); // fe80::/10 (not only fe80:)
  assert.ok(xray.isPrivateIp("fc00::1"));
  assert.ok(xray.isPrivateIp("fd12:3456:789a::1"));
  assert.ok(!xray.isPrivateIp("8.8.8.8"));
  assert.ok(!xray.isPrivateIp("2001:4860:4860::8888"));

  // mC0de net-safety v1.0.1 shared vectors (D1)
  for (const ip of [
    "::7f00:1",
    "::ffff:7f00:1",
    "::ffff:127.0.0.1",
    "127.0.0.1",
    "10.0.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "fe80::1",
    "fc00::1",
    "::1",
    "100.64.0.1",
  ]) {
    assert.ok(xray.isPrivateIp(ip), `expected private: ${ip}`);
  }
  {
    const urlHost = new URL("http://[::127.0.0.1]/").hostname.replace(/^\[|\]$/g, "");
    assert.ok(xray.isPrivateIp(urlHost), `URL [::127.0.0.1] -> ${urlHost}`);
  }
  assert.ok(!xray.isPrivateIp("8.8.8.8"));
  assert.ok(!xray.isPrivateIp("2606:4700::1111"));
  await assert.rejects(
    () => xray.fetchSingleProbe("http://[::7f00:1]/", { allowPrivate: false, timeoutMs: 800 }),
    (err) =>
      err &&
      (err.code === "ERR_PRIVATE_ADDRESS" || /private|link-local|Refusing/i.test(String(err.message || err)))
  );

  // 3. Credential rejection
  assert.throws(() => xray.normalizeTargetUrl("https://user:pass@example.com/"), /credentials/i);
  assert.throws(() => xray.rejectEmbeddedCredentials(new URL("http://a:b@host/")), /credentials/i);

  // 4. Redaction
  const redacted = xray.redactUrl("https://example.com/path?token=abc&q=ok&api_key=secret");
  assert.ok(redacted.includes("token=[REDACTED]"));
  assert.ok(redacted.includes("api_key=[REDACTED]"));
  assert.ok(redacted.includes("q=ok"));
  assert.ok(!redacted.includes("abc"));
  assert.ok(!redacted.includes("secret"));

  // 5. Remediation & Stack Detection
  const mockResponse = {
    finalUrl: "https://example.com/",
    statusCode: 200,
    headers: { server: "nginx/1.24.0" },
    latency: { samples: 3, avgMs: 120, minMs: 110, maxMs: 135, allMs: [110, 120, 135] },
    byteLength: 2048,
    redirects: 0,
    body: `<html><head><title>Short</title></head><body><img src="a.png"></body></html>`,
  };
  const report = xray.evaluateAudit(mockResponse);
  assert.strictEqual(report.detectedStack, "Nginx");
  const cspCheck = report.checks.find((c) => c.id === "sec_csp");
  assert.strictEqual(cspCheck.status, "WARN");
  assert.ok(cspCheck.remediation.snippets.Nginx.includes("Content-Security-Policy-Report-Only"));
  assert.ok(
    cspCheck.remediation.snippets["Apache / LiteSpeed (.htaccess)"].includes(
      "Content-Security-Policy-Report-Only"
    )
  );
  assert.ok(!Object.prototype.hasOwnProperty.call(cspCheck.remediation.snippets, "HTML"));
  assert.ok(!Object.prototype.hasOwnProperty.call(cspCheck.remediation.snippets, "Apache"));
  assert.ok(!JSON.stringify(cspCheck.remediation.snippets).includes("http-equiv"));
  assert.strictEqual(xray.exitCodeForReport(report), 2); // missing viewport = FAIL

  // 5b. Cloudflare 403 + cf-ray → inconclusive, no score, other checks skipped
  const cf403 = xray.evaluateAudit({
    ...mockResponse,
    statusCode: 403,
    headers: { "cf-ray": "7a1b2c3d4e5f6g7h-SJC", server: "cloudflare" },
    body: "<html><head><title>Blocked By Cloudflare Challenge Page Title</title><meta name=\"viewport\" content=\"width=device-width\"></head><body><h1>Attention</h1><h1>Required</h1></body></html>",
  });
  assert.strictEqual(cf403.inconclusive, true);
  assert.strictEqual(cf403.inconclusiveReason, "cloudflare_block");
  assert.strictEqual(cf403.score, null);
  assert.strictEqual(cf403.checks.length, 1);
  assert.strictEqual(cf403.checks[0].id, "http_status");
  assert.ok(!cf403.checks.some((c) => c.id === "seo_title" || c.id === "sec_csp"));
  const statusCheck = cf403.checks.find((c) => c.id === "http_status");
  assert.strictEqual(statusCheck.status, "FAIL");
  assert.ok(/Cloudflare/i.test(statusCheck.detail));
  assert.ok(statusCheck.detail.includes("cf-ray"));
  assert.strictEqual(xray.exitCodeForReport(cf403), 2);
  assert.strictEqual(xray.formatScoreDisplay(cf403), "Inconclusive");

  const cfTxt = xray.formatTextReport(cf403);
  assert.ok(/Inconclusive/i.test(cfTxt));
  assert.ok(!/Score:\s+\d+\/100/.test(cfTxt));
  assert.ok(/skipped/i.test(cfTxt));

  const cfHtml = xray.formatHtmlReport(cf403);
  assert.ok(cfHtml.includes("Inconclusive"));
  assert.ok(!cfHtml.includes(">85/100<") && !/\b\d+\/100\b/.test(cfHtml.replace(/v1\.2\.3/g, "")));
  assert.ok(/Cloudflare/i.test(cfHtml));

  const cfCsv = xray.formatCsvReport(cf403);
  assert.ok(cfCsv.includes("inconclusive"));
  assert.ok(cfCsv.includes(",yes,") || /Inconclusive","yes"/i.test(cfCsv) || cfCsv.includes("yes"));
  assert.ok(cfCsv.includes("http_status"));
  assert.ok(!cfCsv.split("\n").some((line) => line.includes("seo_title")));

  // 5c. History key strips query/fragment/credentials; migrate on load
  assert.strictEqual(
    xray.historyKeyFromUrl("https://user:pass@example.com/path?token=abc#frag"),
    "https://example.com/path"
  );
  const dirtyHistory = path.join(os.tmpdir(), `mc0de-xray-hist-migrate-${Date.now()}.json`);
  fs.writeFileSync(
    dirtyHistory,
    JSON.stringify(
      [
        {
          target: "https://example.com/page?token=secret&x=1#top",
          generatedAt: "2026-01-01T00:00:00.000Z",
          score: 50,
          avgLatencyMs: 100,
          checks: [{ id: "http_status", label: "HTTP status", status: "PASS" }],
        },
      ],
      null,
      2
    ),
    "utf8"
  );
  const originalBytes = fs.readFileSync(dirtyHistory);
  const migrated = xray.loadHistory(dirtyHistory);
  assert.strictEqual(migrated[0].target, "https://example.com/page");
  assert.ok(!JSON.stringify(migrated).includes("secret"));
  assert.deepStrictEqual(fs.readFileSync(dirtyHistory),originalBytes);
  const rewritten = JSON.parse(fs.readFileSync(dirtyHistory, "utf8"));
  assert.ok(rewritten[0].target.includes("?"));
  const diffMatch = xray.compareWithPrevious(
    { target: "https://example.com/page?other=1", score: 60, latency: { avgMs: 90 }, checks: [] },
    migrated
  );
  assert.ok(diffMatch);
  assert.strictEqual(diffMatch.scoreDelta, 10);
  fs.unlinkSync(dirtyHistory);

  const cleanMock = {
    ...mockResponse,
    headers: {
      server: "nginx/1.24.0",
      "content-security-policy": "default-src 'self'",
      "x-frame-options": "SAMEORIGIN",
      "x-content-type-options": "nosniff",
      "strict-transport-security": "max-age=31536000",
    },
    body: `<html lang="en"><head><title>Valid Page Title Length Here</title><meta name="description" content="Desc"><meta name="viewport" content="width=device-width"></head><body><h1>Hi</h1><img src="a.png" alt="ok"></body></html>`,
  };
  const cleanReport = xray.evaluateAudit(cleanMock);
  assert.strictEqual(xray.exitCodeForReport(cleanReport), 0);

  // 6. CSV export + formula injection protection + HTML backlink
  const csv = xray.formatCsvReport(report);
  assert.ok(csv.startsWith("Check ID,"));
  assert.ok(csv.includes("sec_csp"));
  const formulaCsv = xray.formatCsvReport({
    ...report,
    checks: [{ id: "x", category: "T", label: "=cmd", status: "FAIL", detail: "+1" }],
  });
  assert.ok(formulaCsv.includes("'=cmd") || formulaCsv.includes("\"'=cmd"));

  const htmlOut = xray.formatHtmlReport(report);
  assert.ok(htmlOut.includes('href="https://mc0de.com/"'));
  assert.ok(htmlOut.includes("mC0de.com"));

  // 7. Arg validation
  assert.throws(() => xray.parseArgs(["--nope"]), /Unknown option/);
  assert.throws(() => xray.parseArgs(["a.com", "b.com"]), /extra arguments/i);
  assert.throws(() => xray.parseArgs(["--export"]), /requires a mode/i);
  assert.throws(() => xray.parseArgs(["--export", "pdf"]), /Unsupported export mode/i);
  const parsed = xray.parseArgs(["example.com", "--fast", "--json", "--export", "csv", "--out", "/tmp"]);
  assert.strictEqual(parsed.fast, true);
  assert.strictEqual(parsed.json, true);
  assert.strictEqual(parsed.exportMode, "c");
  assert.strictEqual(xray.normalizeExportMode("all"), "a");

  // 8. --version CLI
  const ver = spawnSync(process.execPath, [path.join(__dirname, "mc0de-xray.cjs"), "--version"], {
    encoding: "utf8",
  });
  assert.strictEqual(ver.status, 0);
  assert.strictEqual(ver.stdout.trim(), "1.2.6");

  // 9. Live local fixture: history, redaction on target with token, exit codes
  const tmpHistory = path.join(os.tmpdir(), `mc0de-xray-test-${Date.now()}.json`);
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "mc0de-xray-out-"));
  const { server, port } = await makeServer((req, res) => {
    if (req.url && req.url.includes("/loop")) {
      res.writeHead(302, { Location: `http://127.0.0.1:${port}/loop` });
      res.end();
      return;
    }
    if (req.url && req.url.includes("/noloc")) {
      res.writeHead(302);
      res.end();
      return;
    }
    if (req.url && req.url.includes("/slow")) {
      // hang body longer than short timeout tests use separately
      res.writeHead(200, { "Content-Type": "text/html" });
      return;
    }
    if (req.url && req.url.includes("/private-redirect")) {
      res.writeHead(302, { Location: "http://127.0.0.1/" });
      res.end();
      return;
    }
    res.writeHead(200, {
      "Content-Type": "text/html",
      "X-Content-Type-Options": "nosniff",
      Server: "nginx",
    });
    res.end(
      `<html lang="en"><head><title>Valid Page Title Length Here</title><meta name="description" content="Desc"><meta name="viewport" content="width=device-width"></head><body><h1>Hi</h1></body></html>`
    );
  });

  try {
    const first = await xray.runAudit(`127.0.0.1:${port}`, { historyPath: tmpHistory, fast: true });
    assert.strictEqual(first.diff, null);
    assert.strictEqual(first.report.latency.samples, 1);

    const second = await xray.runAudit(`127.0.0.1:${port}`, { historyPath: tmpHistory, fast: true });
    assert.ok(second.diff !== null);
    assert.strictEqual(second.diff.scoreDelta, 0);

    const htmlDiff = xray.formatHtmlReport(second.report, second.diff);
    assert.ok(htmlDiff.includes("<!DOCTYPE html>"));
    assert.ok(htmlDiff.includes("Before / After Comparison"));
    assert.ok(htmlDiff.includes('href="https://mc0de.com/"'));

    // Report display still redacts sensitive query; history stores origin+path only
    const withToken = await xray.runAudit(`127.0.0.1:${port}/?token=supersecret&n=1`, {
      historyPath: tmpHistory,
      fast: true,
    });
    assert.ok(withToken.report.target.includes("token=[REDACTED]"));
    assert.ok(!withToken.report.target.includes("supersecret"));
    const hist = JSON.parse(fs.readFileSync(tmpHistory, "utf8"));
    assert.ok(hist.every((h) => !h.target.includes("?")));
    assert.ok(hist.every((h) => !h.target.includes("#")));
    assert.ok(!JSON.stringify(hist).includes("supersecret"));
    assert.ok(hist.some((h) => h.target === `http://127.0.0.1:${port}/`));

    // CSV export via exportReports
    const exported = xray.exportReports(second.report, second.diff, "c", tmpOut);
    assert.ok(exported.ok);
    assert.ok(exported.files[0].endsWith(".csv"));
    const previousBytes = fs.readFileSync(exported.files[0]);
    const write = fs.writeFileSync;
    try {
      fs.writeFileSync = (_,data,opts) => write(exported.files[0],data,opts);
      assert.strictEqual(xray.exportReports(first.report,null,"c",tmpOut).ok,false);
      assert.deepStrictEqual(fs.readFileSync(exported.files[0]),previousBytes);
    } finally { fs.writeFileSync = write; }
    const csvBody = fs.readFileSync(exported.files[0], "utf8");
    assert.ok(csvBody.includes("Check ID"));

    // Redirect loop fails
    await assert.rejects(
      () => xray.fetchSingleProbe(`http://127.0.0.1:${port}/loop`, { allowPrivate: true, timeoutMs: 3000 }),
      /Redirect loop/i
    );

    // Missing Location fails
    await assert.rejects(
      () => xray.fetchSingleProbe(`http://127.0.0.1:${port}/noloc`, { allowPrivate: true, timeoutMs: 3000 }),
      /Location/i
    );

    // Public→private redirect blocked when allowPrivate=false (simulate by probing private-redirect without allowPrivate)
    // Server is on 127.0.0.1; without allowPrivate the initial resolve itself is refused.
    await assert.rejects(
      () =>
        xray.fetchSingleProbe(`http://127.0.0.1:${port}/private-redirect`, {
          allowPrivate: false,
          timeoutMs: 3000,
        }),
      /private|link-local|Refusing/i
    );

    // Wall-clock timeout on hanging body
    await assert.rejects(
      () =>
        xray.fetchSingleProbe(`http://127.0.0.1:${port}/slow`, {
          allowPrivate: true,
          collectBody: true,
          timeoutMs: 400,
        }),
      (err) => err && (err.code === "ERR_MC0DE_TIMEOUT" || /timed out/i.test(err.message))
    );

    // CLI exit code 2 when FAIL present (missing viewport page).
    // Use async spawn so this process can still accept HTTP while the child runs.
    const badServer = await makeServer((req, res) => {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><head><title>x</title></head><body></body></html>");
    });
    try {
      const cli = await spawnNodeAsync([
        path.join(__dirname, "mc0de-xray.cjs"),
        `127.0.0.1:${badServer.port}`,
        "--fast",
        "--json",
      ]);
      assert.strictEqual(cli.status, 2);
      const jsonOut = JSON.parse(cli.stdout);
      assert.ok(jsonOut.checks.some((c) => c.status === "FAIL"));
      assert.ok(!cli.stdout.includes("__  __")); // no banner in JSON stdout
    } finally {
      badServer.server.close();
    }

    // Invalid args exit 1
    const badArgs = spawnSync(process.execPath, [path.join(__dirname, "mc0de-xray.cjs"), "--bogus"], {
      encoding: "utf8",
    });
    assert.strictEqual(badArgs.status, 1);
  } finally {
    server.close();
    if (fs.existsSync(tmpHistory)) fs.unlinkSync(tmpHistory);
    for (const f of fs.readdirSync(tmpOut)) fs.unlinkSync(path.join(tmpOut, f));
    fs.rmdirSync(tmpOut);
  }

  assert(!JSON.stringify(xray.evaluateAudit({...mockResponse,headers:{server:"QA-MARKER-7f3k9x2p"}})).includes("QA-MARKER"));
  // Verify address policy before allowing any socket call.
  const originalRequest=http.request;
  let requests=0;
  http.request=()=>{requests++;throw new Error("Unexpected socket");};
  try {
    for(const literal of ["192.0.2.1","198.51.100.1","203.0.113.1","[2001:db8::1]","240.0.0.1","224.0.0.1"]) {
      await assert.rejects(xray.fetchSingleProbe("http://"+literal+"/",{timeoutMs:500}),e=>e.code==="ERR_PRIVATE_ADDRESS");
    }
    assert.strictEqual(requests,0);
  }finally{http.request=originalRequest;}
  // Instrument the child before the CLI imports DNS or opens a socket.
  const sandbox=fs.mkdtempSync(path.join(os.tmpdir(),"xray-refused-"));
  const preload=path.join(sandbox,"offline.cjs");
  const message="Refused: this address is private, local or reserved, so it was not scanned.";
  fs.writeFileSync(preload,[
    'require("net").Socket.prototype.connect = function(){ process.exit(93); };',
    'require("dns").lookup = (host,opts,cb) => host==="reserved.invalid" ? cb(null,{address:"198.18.0.1",family:4}) : cb(Object.assign(new Error("DNS fixture"),{code:"ENOTFOUND"}));'
  ].join("\n"),{flag:"wx"});
  try {
    for(const target of ["http://[::7f00:1]/","http://198.18.0.1/","http://10.0.0.1/","http://reserved.invalid/","http://absent.invalid/"]){
      for(const json of [false,true]){
        const child=spawnSync(process.execPath,["--require",preload,path.join(__dirname,"mc0de-xray.cjs"),target,...(json?["--json"]:[])],{encoding:"utf8",timeout:8000});
        assert.strictEqual(child.status,1,"must refuse without connecting");
        assert.strictEqual(child.stdout,"");
        const dnsFailure=target.includes("absent.invalid");
        const expected=json ? JSON.stringify(dnsFailure ? {error:"Operation failed"} : {error:"PRIVATE_ADDRESS",message})
          : dnsFailure ? "[SCAN ERROR] Operation failed" : message;
        assert.strictEqual(child.stderr,expected+"\n");
      }
    }
  } finally {fs.unlinkSync(preload);fs.rmdirSync(sandbox);}

  console.log("All v1.2.6 regression tests passed!");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
