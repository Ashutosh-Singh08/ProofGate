#!/usr/bin/env node
/*
 * Node load driver for the ProofGate webhook plane (milestone 10).
 *
 * Same shape as benchmarks/k6-webhook-load.js, without a k6 dependency:
 *   - N concurrent virtual users (default 500) posting GitHub-signed webhooks to
 *     POST /webhooks/github with a valid `x-hub-signature-256` header;
 *   - a share of VUs that additionally hold the SSE progress stream of the scan their
 *     webhook created (GET /api/scans/:scanId/events);
 *   - latency percentiles (nearest-rank), error rate, status histogram, throughput;
 *   - thresholds (p95 latency, error rate) reported as pass/fail.
 *
 * The driver can start a local `@proofgate/server` itself (--server-bin) and only ever
 * kills the process it started. If the server binary is missing or does not come up, the
 * run is reported as NOT EXERCISED — no numbers are produced.
 *
 * Usage:
 *   node scripts/load-webhooks.cjs --url http://127.0.0.1:8080 --secret dev-secret
 *   node scripts/load-webhooks.cjs --server-bin packages/server/dist/bin.js --server-port 18080 --secret dev-secret
 *   node scripts/load-webhooks.cjs --print-sample          # signs one payload, performs no load
 *
 * Options (all also available as env vars where noted):
 *   --url <base>              target base URL              (PROOFGATE_URL, default http://127.0.0.1:8080)
 *   --secret <s>              GITHUB_WEBHOOK_SECRET        (GITHUB_WEBHOOK_SECRET, required for a run)
 *   --repo <owner/name>       repository in the payload     (default acme/widgets)
 *   --concurrency <n>         concurrent virtual users     (default 500)
 *   --duration <seconds>      test duration                (default 60)
 *   --sse-share <0..1>        share of VUs holding SSE     (default 0.1)
 *   --sse-hold-ms <ms>        how long an SSE stream is held (default 5000)
 *   --token <jwt>             bearer token for SSE         (PROOFGATE_TOKEN, optional)
 *   --timeout-ms <ms>         per-request timeout          (default 10000)
 *   --p95-ms <ms>             threshold                    (default 500)
 *   --max-error-rate <r>      threshold                    (default 0.01)
 *   --out <file>              JSON report path             (default benchmarks/out/load-report.json)
 *   --server-bin <file>       spawn this entry point with node before the run
 *   --server-port <n>         PORT for the spawned server  (default 18080)
 *   --server-wait-ms <ms>     how long to wait for /api/health (default 30000)
 *   --server-env <K=V,K=V>    extra env for the spawned server
 *   --print-sample            sign one payload, print headers, exit (no load, no report)
 *   --selftest-stub           run against an in-process stub that verifies the HMAC signature
 *                             and answers 202 + an SSE stream. This validates THIS DRIVER ONLY;
 *                             the report is titled "self-test" and must never be quoted as a
 *                             measurement of the ProofGate server.
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

function parseArgs(argv) {
  const options = {
    url: process.env.PROOFGATE_URL || 'http://127.0.0.1:8080',
    secret: process.env.GITHUB_WEBHOOK_SECRET || '',
    repo: 'acme/widgets',
    concurrency: 500,
    duration: 60,
    sseShare: 0.1,
    sseHoldMs: 5000,
    token: process.env.PROOFGATE_TOKEN || '',
    timeoutMs: 10000,
    p95Ms: 500,
    maxErrorRate: 0.01,
    out: path.join(__dirname, '..', 'benchmarks', 'out', 'load-report.json'),
    serverBin: null,
    serverPort: 18080,
    serverWaitMs: 30000,
    serverEnv: {},
    printSample: false,
    selftestStub: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => argv[++i];
    if (arg === '--url') options.url = next();
    else if (arg === '--secret') options.secret = next();
    else if (arg === '--repo') options.repo = next();
    else if (arg === '--concurrency') options.concurrency = Number(next());
    else if (arg === '--duration') options.duration = Number(next());
    else if (arg === '--sse-share') options.sseShare = Number(next());
    else if (arg === '--sse-hold-ms') options.sseHoldMs = Number(next());
    else if (arg === '--token') options.token = next();
    else if (arg === '--timeout-ms') options.timeoutMs = Number(next());
    else if (arg === '--p95-ms') options.p95Ms = Number(next());
    else if (arg === '--max-error-rate') options.maxErrorRate = Number(next());
    else if (arg === '--out') options.out = path.resolve(next());
    else if (arg === '--server-bin') options.serverBin = path.resolve(next());
    else if (arg === '--server-port') options.serverPort = Number(next());
    else if (arg === '--server-wait-ms') options.serverWaitMs = Number(next());
    else if (arg === '--server-env') {
      for (const pair of next().split(',')) {
        const index = pair.indexOf('=');
        if (index > 0) options.serverEnv[pair.slice(0, index)] = pair.slice(index + 1);
      }
    } else if (arg === '--print-sample') options.printSample = true;
    else if (arg === '--selftest-stub') options.selftestStub = true;
    else if (arg === '--help' || arg === '-h') {
      console.log('see the header of scripts/load-webhooks.cjs for the full option list');
      process.exit(0);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return options;
}

function buildPayload(options, vu, attempt) {
  const delivery = crypto.randomBytes(16).toString('hex');
  const number = 1 + ((vu + attempt) % 500);
  return {
    delivery,
    body: JSON.stringify({
      action: 'opened',
      number,
      delivery,
      repository: { id: 1000 + (vu % 50), full_name: options.repo, private: false },
      pull_request: {
        number,
        state: 'open',
        head: { sha: delivery, ref: 'feature/load-test' },
        base: { sha: '0'.repeat(40), ref: 'main' },
      },
      sender: { id: 900000 + (vu % 100), login: 'load-test' },
    }),
  };
}

function sign(secret, body) {
  return `sha256=${crypto.createHmac('sha256', secret).update(body, 'utf8').digest('hex')}`;
}

function percentile(values, p) {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return sorted[index];
}

function requestOnce(target, method, body, headers, timeoutMs, agent) {
  return new Promise((resolve) => {
    const url = new URL(target);
    const client = url.protocol === 'https:' ? https : http;
    const started = process.hrtime.bigint();
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    const req = client.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || (url.protocol === 'https:' ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method,
        headers: { ...headers, ...(body ? { 'Content-Length': Buffer.byteLength(body) } : {}) },
        agent,
        timeout: timeoutMs,
      },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          text += chunk;
          if (text.length > 1_000_000) text = text.slice(0, 1_000_000);
        });
        res.on('end', () => {
          finish({
            ok: true,
            status: res.statusCode,
            latencyMs: Number(process.hrtime.bigint() - started) / 1e6,
            body: text,
            error: null,
          });
        });
        res.on('error', (error) => {
          finish({ ok: false, status: null, latencyMs: Number(process.hrtime.bigint() - started) / 1e6, body: '', error: error.message });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error(`timeout after ${timeoutMs}ms`));
    });
    req.on('error', (error) => {
      finish({ ok: false, status: null, latencyMs: Number(process.hrtime.bigint() - started) / 1e6, body: '', error: error.message });
    });
    if (body) req.write(body);
    req.end();
  });
}

function openSse(target, headers, holdMs, agent) {
  return new Promise((resolve) => {
    const url = new URL(target);
    const client = url.protocol === 'https:' ? https : http;
    const started = process.hrtime.bigint();
    const req = client.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || (url.protocol === 'https:' ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        headers,
        agent,
      },
      (res) => {
        let buffer = '';
        let frames = 0;
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          buffer += chunk;
          const parts = buffer.split('\n\n');
          buffer = parts.pop() ?? '';
          frames += parts.length;
        });

        const timer = setTimeout(() => {
          req.destroy();
          resolve({
            ok: res.statusCode === 200,
            status: res.statusCode,
            frames,
            heldMs: Number(process.hrtime.bigint() - started) / 1e6,
            error: res.statusCode === 200 ? null : `sse status ${res.statusCode}`,
          });
        }, holdMs);
        res.on('end', () => {
          clearTimeout(timer);
          resolve({ ok: res.statusCode === 200, status: res.statusCode, frames, heldMs: Number(process.hrtime.bigint() - started) / 1e6, error: null });
        });
        res.on('error', (error) => {
          clearTimeout(timer);
          resolve({ ok: false, status: res.statusCode, frames, heldMs: Number(process.hrtime.bigint() - started) / 1e6, error: error.message });
        });
      },
    );
    req.on('error', (error) => {
      resolve({ ok: false, status: null, frames: 0, heldMs: Number(process.hrtime.bigint() - started) / 1e6, error: error.message });
    });
    req.end();
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * In-process stub used by --selftest-stub. It verifies the signature exactly like the server is
 * documented to (`crypto.timingSafeEqual` over an HMAC-SHA256 of the raw body) and answers 202
 * with a scanId, plus an SSE stream. It exists to prove this driver works; it is NOT a model of
 * the server's performance and its numbers must not be reported as such.
 */
function startSelfTestStub(secret) {
  const validFor = () => crypto.randomUUID();
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/api/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, db: 'up', redis: 'up', stub: true }));
      return;
    }

    if (req.method === 'POST' && url.pathname === '/webhooks/github') {
      const chunks = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        const expected = `sha256=${crypto.createHmac('sha256', secret).update(body, 'utf8').digest('hex')}`;
        const provided = String(req.headers['x-hub-signature-256'] ?? '');
        const valid =
          provided.length === expected.length &&
          crypto.timingSafeEqual(Buffer.from(provided, 'utf8'), Buffer.from(expected, 'utf8'));

        if (!valid) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { code: 'unauthorized', message: 'bad signature' } }));
          return;
        }

        // Same required shape as packages/server/src/webhooks.ts (WebhookSchema).
        let parsed = null;
        try {
          parsed = JSON.parse(body);
        } catch {
          parsed = null;
        }
        const pr = parsed && parsed.pull_request;
        const shapeOk =
          parsed !== null &&
          typeof parsed.action === 'string' &&
          parsed.repository &&
          typeof parsed.repository.id === 'number' &&
          typeof parsed.repository.full_name === 'string' &&
          pr &&
          typeof pr.number === 'number' &&
          typeof pr.state === 'string' &&
          pr.head &&
          typeof pr.head.sha === 'string' &&
          typeof pr.head.ref === 'string' &&
          pr.base &&
          typeof pr.base.sha === 'string' &&
          typeof pr.base.ref === 'string' &&
          (parsed.sender === undefined ||
            (typeof parsed.sender.id === 'number' && typeof parsed.sender.login === 'string'));

        if (!shapeOk) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { code: 'validation', message: 'invalid webhook payload' } }));
          return;
        }

        res.writeHead(202, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ accepted: true, scanId: validFor() }));
      });
      return;
    }

    if (req.method === 'GET' && /^\/api\/scans\/[^/]+\/events$/.test(url.pathname)) {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      res.write(`event: phase\ndata: ${JSON.stringify({ phase: 'queued' })}\n\n`);
      res.write(`event: phase\ndata: ${JSON.stringify({ phase: 'indexing' })}\n\n`);
      res.write(`event: phase\ndata: ${JSON.stringify({ phase: 'done' })}\n\n`);
      res.end();
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { code: 'not_found', message: 'stub route' } }));
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${address.port}` });
    });
  });
}

async function waitForHealth(baseUrl, timeoutMs, agent) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    const response = await requestOnce(`${baseUrl}/api/health`, 'GET', null, { Accept: 'application/json' }, 2000, agent);
    if (response.ok) return { up: true, status: response.status, body: response.body };
    lastError = response.error;
    await sleep(500);
  }
  return { up: false, status: null, body: '', error: lastError ?? 'no response' };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));

  if (options.printSample) {
    const { body, delivery } = buildPayload(options, 1, 1);
    console.log('POST /webhooks/github');
    console.log(
      JSON.stringify(
        {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'pull_request',
          'X-GitHub-Delivery': delivery,
          'X-Hub-Signature-256': options.secret ? sign(options.secret, body) : '<GITHUB_WEBHOOK_SECRET not set: no signature>',
        },
        null,
        2,
      ),
    );
    console.log('body:');
    console.log(body);
    console.log('');
    console.log('No load was performed and no report was written (--print-sample).');
    return;
  }

  const report = {
    schema: 'proofgate.load-report/1',
    driver: 'scripts/load-webhooks.cjs (Node HTTP driver, not k6)',
    generatedAt: new Date().toISOString(),
    command: `node scripts/load-webhooks.cjs${process.argv.slice(2).map((arg) => ` ${arg}`).join('')}`,
    exercised: false,
    reason: null,
    target: options.url,
    selfTest: options.selftestStub,
    disclaimer: options.selftestStub
      ? 'SELF-TEST: the target is an in-process stub that verifies the HMAC signature. These numbers validate this driver only and are NOT a measurement of @proofgate/server.'
      : null,
    config: {
      concurrency: options.concurrency,
      durationSeconds: options.duration,
      sseShare: options.sseShare,
      sseHoldMs: options.sseHoldMs,
      timeoutMs: options.timeoutMs,
      repo: options.repo,
      secretProvided: options.secret.length > 0,
      tokenProvided: options.token.length > 0,
      thresholds: { p95Ms: options.p95Ms, maxErrorRate: options.maxErrorRate },
    },
    server: null,
    results: null,
  };

  const write = () => {
    fs.mkdirSync(path.dirname(options.out), { recursive: true });
    fs.writeFileSync(options.out, `${JSON.stringify(report, null, 2)}\n`);
    console.log(`\nwrote ${path.relative(process.cwd(), options.out)}`);
  };

  if (!options.secret) {
    report.reason = 'GITHUB_WEBHOOK_SECRET / --secret was not provided; a signature-valid run is impossible';
    console.error(report.reason);
    write();
    process.exitCode = 3;
    return;
  }

  const agent = new http.Agent({ keepAlive: true, maxSockets: Math.max(64, options.concurrency * 2) });

  // --- optional: in-process stub (driver self-test) -----------------------
  let stub = null;
  if (options.selftestStub) {
    const started = await startSelfTestStub(options.secret);
    stub = started.server;
    options.url = started.baseUrl;
    report.target = `${started.baseUrl} (in-process self-test stub)`;
  }
  const closeStub = () => {
    if (stub) stub.close();
  };

  // --- optional: start a local server we own --------------------------------
  let child = null;
  let serverLog = '';
  if (options.serverBin) {
    if (!fs.existsSync(options.serverBin)) {
      report.reason = `server entry point does not exist: ${path.relative(process.cwd(), options.serverBin)} — the load test was NOT exercised`;
      report.server = { attempted: true, started: false, bin: options.serverBin };
      console.error(report.reason);
      closeStub();
      write();
      process.exitCode = 3;
      return;
    }

    child = spawn(process.execPath, [options.serverBin], {
      env: {
        ...process.env,
        PORT: String(options.serverPort),
        GITHUB_WEBHOOK_SECRET: options.secret,
        ...options.serverEnv,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout.on('data', (chunk) => {
      serverLog += chunk;
      if (serverLog.length > 20000) serverLog = serverLog.slice(-20000);
    });
    child.stderr.on('data', (chunk) => {
      serverLog += chunk;
      if (serverLog.length > 20000) serverLog = serverLog.slice(-20000);
    });

    let exited = false;
    child.on('exit', (code) => {
      exited = true;
      report.server = { attempted: true, started: true, exitedEarly: true, exitCode: code };
    });

    const baseUrl = `http://127.0.0.1:${options.serverPort}`;
    const health = await waitForHealth(baseUrl, options.serverWaitMs, agent);
    if (exited || !health.up) {
      report.reason = `spawned server did not become healthy within ${options.serverWaitMs}ms (${health.error ?? 'no response'}) — the load test was NOT exercised`;
      report.server = {
        attempted: true,
        started: true,
        healthy: false,
        bin: options.serverBin,
        healthError: health.error ?? null,
        logTail: serverLog.slice(-4000),
      };
      console.error(report.reason);
      if (serverLog.trim().length > 0) console.error(`--- server log tail ---\n${serverLog.slice(-2000)}`);
      if (!exited) child.kill();
      closeStub();
      write();
      process.exitCode = 3;
      return;
    }

    report.server = {
      attempted: true,
      started: true,
      healthy: true,
      bin: options.serverBin,
      port: options.serverPort,
      extraEnv: options.serverEnv,
      healthStatus: health.status,
      healthBody: health.body,
    };
    options.url = baseUrl;
    report.target = baseUrl;
  }

  // --- the run ---------------------------------------------------------------
  const sseVus = Math.max(0, Math.round(options.concurrency * options.sseShare));
  const webhookVus = Math.max(1, options.concurrency - sseVus);
  const endAt = Date.now() + options.duration * 1000;

  const latencies = [];
  const statusCounts = {};
  let errors = 0;
  let signatureRejected = 0;
  let rateLimited = 0;
  let accepted = 0;
  let deduplicated = 0;
  let notAccepted = 0;
  const errorSamples = [];
  const sse = { opened: 0, frames: 0, errors: 0, statuses: {}, heldMs: [] };

  let connectionFailure = null;

  /** The server answers 202 with `{ accepted, scanId, deduplicated?, ignored? }`. */
  const tallyBody = (text) => {
    if (!text) return;
    try {
      const body = JSON.parse(text);
      if (body.deduplicated === true) deduplicated += 1;
      if (body.accepted === false) notAccepted += 1;
    } catch {
      /* not JSON: nothing to count */
    }
  };

  const webhookVu = async (vu) => {
    let attempt = 0;
    while (Date.now() < endAt && !connectionFailure) {
      attempt += 1;
      const { body, delivery } = buildPayload(options, vu, attempt);
      const response = await requestOnce(
        `${options.url}/webhooks/github`,
        'POST',
        body,
        {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'pull_request',
          'X-GitHub-Delivery': delivery,
          'X-Hub-Signature-256': sign(options.secret, body),
          'User-Agent': 'GitHub-Hookshot/proofgate-load-driver',
        },
        options.timeoutMs,
        agent,
      );

      if (!response.ok) {
        errors += 1;
        if (errorSamples.length < 10) errorSamples.push(response.error);
        if (latencies.length === 0 && errors >= 5) connectionFailure = response.error;
        continue;
      }

      latencies.push(response.latencyMs);
      statusCounts[response.status] = (statusCounts[response.status] ?? 0) + 1;
      if (response.status === 202) {
        accepted += 1;
        tallyBody(response.body);
      } else if (response.status === 401) signatureRejected += 1;
      else if (response.status === 429) rateLimited += 1;
      else errors += 1;
    }
  };

  const sseVu = async (vu) => {
    let attempt = 0;
    while (Date.now() < endAt && !connectionFailure) {
      attempt += 1;
      const { body, delivery } = buildPayload(options, vu, attempt);
      const created = await requestOnce(
        `${options.url}/webhooks/github`,
        'POST',
        body,
        {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'pull_request',
          'X-GitHub-Delivery': delivery,
          'X-Hub-Signature-256': sign(options.secret, body),
          'User-Agent': 'GitHub-Hookshot/proofgate-load-driver',
        },
        options.timeoutMs,
        agent,
      );

      if (!created.ok) {
        errors += 1;
        if (errorSamples.length < 10) errorSamples.push(created.error);
        if (latencies.length === 0 && errors >= 5) connectionFailure = created.error;
        continue;
      }
      latencies.push(created.latencyMs);
      statusCounts[created.status] = (statusCounts[created.status] ?? 0) + 1;
      if (created.status === 202) {
        accepted += 1;
        tallyBody(created.body);
      } else if (created.status === 401) signatureRejected += 1;
      else if (created.status === 429) rateLimited += 1;
      else errors += 1;

      let scanId = null;
      try {
        scanId = JSON.parse(created.body).scanId ?? null;
      } catch {
        scanId = null;
      }
      if (!scanId) continue;

      const stream = await openSse(
        `${options.url}/api/scans/${scanId}/events`,
        {
          Accept: 'text/event-stream',
          ...(options.token ? { Authorization: `Bearer ${options.token}` } : {}),
        },
        options.sseHoldMs,
        agent,
      );
      sse.statuses[stream.status ?? 'none'] = (sse.statuses[stream.status ?? 'none'] ?? 0) + 1;
      sse.heldMs.push(stream.heldMs);
      if (stream.ok) {
        sse.opened += 1;
        sse.frames += stream.frames;
      } else {
        sse.errors += 1;
      }
      if (Date.now() >= endAt) break;
    }
  };

  const startedAt = Date.now();
  const workers = [];
  for (let vu = 0; vu < webhookVus; vu += 1) workers.push(webhookVu(vu));
  for (let vu = 0; vu < sseVus; vu += 1) workers.push(sseVu(vu + webhookVus));
  await Promise.all(workers);
  const ranForMs = Date.now() - startedAt;

  if (child) child.kill();
  closeStub();

  if (latencies.length === 0) {
    report.exercised = false;
    report.reason = connectionFailure
      ? `no request succeeded: ${connectionFailure}`
      : 'no request completed successfully';
    report.results = { attempts: 0, errors, errorSamples };
    console.error(`NOT EXERCISED: ${report.reason}`);
    write();
    process.exitCode = 3;
    return;
  }

  const totalRequests = latencies.length + errors;
  const errorRate = totalRequests === 0 ? 1 : errors / totalRequests;
  const p95 = percentile(latencies, 0.95);

  report.exercised = true;
  report.results = {
    virtualUsers: { webhook: webhookVus, sse: sseVus },
    ranForMs,
    requestsCompleted: latencies.length,
    errorCount: errors,
    errorRate,
    errorSamples,
    throughputRps: Number((latencies.length / (ranForMs / 1000)).toFixed(2)),
    latencyMs: {
      p50: percentile(latencies, 0.5),
      p90: percentile(latencies, 0.9),
      p95,
      p99: percentile(latencies, 0.99),
      min: Math.min(...latencies),
      max: Math.max(...latencies),
      mean: Number((latencies.reduce((sum, value) => sum + value, 0) / latencies.length).toFixed(2)),
      percentileMethod: 'nearest-rank',
    },
    statusCounts,
    webhookAccepted: accepted,
    webhookDeduplicated: deduplicated,
    webhookNotAccepted: notAccepted,
    signatureRejected,
    rateLimited,
    sse: {
      streamsOpened: sse.opened,
      framesReceived: sse.frames,
      errors: sse.errors,
      statuses: sse.statuses,
      medianHeldMs: percentile(sse.heldMs, 0.5),
    },
    thresholds: {
      p95: { limitMs: options.p95Ms, actualMs: p95, pass: p95 !== null && p95 <= options.p95Ms },
      errorRate: { limit: options.maxErrorRate, actual: errorRate, pass: errorRate <= options.maxErrorRate },
      signatureRejected: { limit: 0, actual: signatureRejected, pass: signatureRejected === 0 },
    },
  };

  console.log(`driver: ${report.driver}`);
  if (report.selfTest) console.log(`*** SELF-TEST: ${report.disclaimer}`);
  console.log(`target: ${report.target}`);
  console.log(`VUs: ${webhookVus} webhook + ${sseVus} sse, ran ${ranForMs}ms`);
  console.log(`requests: ${latencies.length} completed, ${errors} errors (error rate ${(errorRate * 100).toFixed(2)}%)`);
  console.log(`latency ms: p50 ${report.results.latencyMs.p50}, p95 ${p95}, p99 ${report.results.latencyMs.p99}`);
  console.log(`statuses: ${JSON.stringify(statusCounts)}`);
  console.log(`sse: ${sse.opened} opened, ${sse.frames} frames, ${sse.errors} errors`);
  console.log(`thresholds: ${JSON.stringify(report.results.thresholds)}`);

  write();

  const thresholdsFailed = Object.values(report.results.thresholds).some((threshold) => threshold.pass === false);
  if (thresholdsFailed) process.exitCode = 1;
}

main().catch((error) => {
  console.error(`load-webhooks failed: ${error && error.stack ? error.stack : error}`);
  process.exitCode = 2;
});
