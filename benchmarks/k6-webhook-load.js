/*
 * k6 load test for the ProofGate webhook plane (milestone 10).
 *
 * Shape: 500 concurrent virtual users posting GitHub-signed webhooks to
 * POST /webhooks/github, plus a share of virtual users that additionally open the
 * SSE progress stream of the scan their webhook created (GET /api/scans/:scanId/events).
 *
 * k6 is NOT installed in this repository's environment, so this script has never been
 * executed here. No results from it may be reported. `scripts/load-webhooks.cjs` is the
 * Node driver with the same shape that can be run locally.
 *
 * Run (needs k6 >= 0.50):
 *   k6 run -e PROOFGATE_URL=http://127.0.0.1:8080 \
 *          -e GITHUB_WEBHOOK_SECRET=dev-secret \
 *          -e PROOFGATE_REPO=acme/widgets \
 *          benchmarks/k6-webhook-load.js
 *
 * Environment:
 *   PROOFGATE_URL            base URL of the server            (default http://127.0.0.1:8080)
 *   GITHUB_WEBHOOK_SECRET    HMAC-SHA256 secret used for x-hub-signature-256 (REQUIRED)
 *   PROOFGATE_REPO           owner/name used in the payload    (default acme/widgets)
 *   PROOFGATE_VUS            concurrent virtual users          (default 500)
 *   PROOFGATE_DURATION       test duration                     (default 2m)
 *   PROOFGATE_SSE_SHARE      0..1 share of VUs that also hold an SSE stream (default 0.1)
 *   PROOFGATE_SSE_HOLD_MS    how long each SSE stream is held  (default 5000)
 *   PROOFGATE_TOKEN          JWT for the SSE/runner endpoints  (optional; without it the
 *                            SSE part is expected to answer 401 and is reported as such)
 *   PROOFGATE_SUMMARY        path for a JSON summary           (default benchmarks/out/k6-summary.json)
 *
 * Notes / limitations, stated honestly:
 *   - k6 has no streaming HTTP client: `http.get` on an SSE endpoint buffers the response and
 *     returns after the read timeout. The SSE scenario therefore measures "connection accepted
 *     and held for PROOFGATE_SSE_HOLD_MS" and the frames received, not true incremental delivery.
 *   - 401/429 responses are counted separately; a 401 must be zero for a signature-valid run.
 */

import http from 'k6/http';
import { check, fail } from 'k6';
import crypto from 'k6/crypto';
import { Counter, Rate, Trend } from 'k6/metrics';

const BASE_URL = __ENV.PROOFGATE_URL || 'http://127.0.0.1:8080';
const SECRET = __ENV.GITHUB_WEBHOOK_SECRET || '';
const REPO = __ENV.PROOFGATE_REPO || 'acme/widgets';
const VUS = Number(__ENV.PROOFGATE_VUS || 500);
const DURATION = __ENV.PROOFGATE_DURATION || '2m';
const SSE_SHARE = Number(__ENV.PROOFGATE_SSE_SHARE || 0.1);
const SSE_HOLD_MS = Number(__ENV.PROOFGATE_SSE_HOLD_MS || 5000);
const TOKEN = __ENV.PROOFGATE_TOKEN || '';
const SUMMARY_PATH = __ENV.PROOFGATE_SUMMARY || 'benchmarks/out/k6-summary.json';

if (!SECRET) {
  fail('GITHUB_WEBHOOK_SECRET is required: the script signs webhooks with it');
}

export const signatureRejected = new Counter('proofgate_signature_rejected');
export const rateLimited = new Counter('proofgate_rate_limited');
export const accepted = new Counter('proofgate_webhook_accepted');
export const unexpectedStatus = new Counter('proofgate_unexpected_status');
export const sseOpened = new Counter('proofgate_sse_opened');
export const sseFrames = new Counter('proofgate_sse_frames');
export const sseDuration = new Trend('proofgate_sse_duration', true);

const SSE_VUS = Math.max(1, Math.round(VUS * SSE_SHARE));
const WEBHOOK_VUS = Math.max(1, VUS - SSE_VUS);

export const options = {
  discardResponseBodies: false,
  scenarios: {
    webhooks: {
      executor: 'constant-vus',
      vus: WEBHOOK_VUS,
      duration: DURATION,
      exec: 'webhookScenario',
      tags: { endpoint: 'webhook' },
    },
    sse: {
      executor: 'constant-vus',
      vus: SSE_VUS,
      duration: DURATION,
      exec: 'sseScenario',
      tags: { endpoint: 'sse' },
    },
  },
  thresholds: {
    'http_req_duration{endpoint:webhook}': ['p(95)<500', 'p(99)<1500'],
    'http_req_failed{endpoint:webhook}': ['rate<0.01'],
    proofgate_signature_rejected: ['count==0'],
    proofgate_unexpected_status: ['count<1'],
    'http_req_duration{endpoint:sse}': ['p(95)<2000'],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

function deliveryId() {
  return crypto.randomBytes(16, 'hex');
}

function payload(delivery) {
  const number = 1 + (__VU % 500);
  return JSON.stringify({
    action: 'opened',
    number,
    delivery,
    repository: {
      id: 1000 + (__VU % 50),
      full_name: REPO,
      private: false,
    },
    pull_request: {
      number,
      state: 'open',
      head: { sha: delivery, ref: 'feature/load-test' },
      base: { sha: '0000000000000000000000000000000000000000', ref: 'main' },
    },
    sender: { id: 900000 + (__VU % 100), login: 'load-test' },
  });
}

function signature(body) {
  return `sha256=${crypto.hmac('sha256', SECRET, body, 'hex')}`;
}

function postWebhook() {
  const delivery = deliveryId();
  const body = payload(delivery);
  const response = http.post(`${BASE_URL}/webhooks/github`, body, {
    headers: {
      'Content-Type': 'application/json',
      'X-GitHub-Event': 'pull_request',
      'X-GitHub-Delivery': delivery,
      'X-Hub-Signature-256': signature(body),
      'User-Agent': 'GitHub-Hookshot/k6',
    },
    tags: { endpoint: 'webhook' },
    timeout: '10s',
  });

  if (response.status === 202) {
    accepted.add(1);
  } else if (response.status === 401) {
    signatureRejected.add(1);
  } else if (response.status === 429) {
    rateLimited.add(1);
  } else {
    unexpectedStatus.add(1);
  }

  check(response, {
    'webhook answered 202 or 429': (r) => r.status === 202 || r.status === 429,
    'webhook signature accepted': (r) => r.status !== 401,
  });

  return response;
}

export function webhookScenario() {
  postWebhook();
}

export function sseScenario() {
  // A realistic flow: the webhook creates the scan, then the client watches its events.
  const created = postWebhook();
  let scanId = null;
  try {
    scanId = created.json('scanId');
  } catch (e) {
    scanId = null;
  }
  if (!scanId) return;

  const started = Date.now();
  const response = http.get(`${BASE_URL}/api/scans/${scanId}/events`, {
    headers: {
      Accept: 'text/event-stream',
      ...(TOKEN ? { Authorization: `Bearer ${TOKEN}` } : {}),
    },
    tags: { endpoint: 'sse' },
    timeout: `${Math.ceil(SSE_HOLD_MS / 1000) + 5}s`,
  });
  sseDuration.add(Date.now() - started);

  if (response.status === 200) {
    sseOpened.add(1);
    const frames = (response.body || '').split('\n\n').filter((chunk) => chunk.trim().length > 0).length;
    sseFrames.add(frames);
  }

  check(response, {
    'sse stream accepted': (r) => r.status === 200 || r.status === 401,
  });
}

export function handleSummary(data) {
  return {
    [SUMMARY_PATH]: JSON.stringify(data, null, 2),
    stdout: JSON.stringify(
      {
        vus: { webhooks: WEBHOOK_VUS, sse: SSE_VUS },
        duration: DURATION,
        webhookAccepted: data.metrics.proofgate_webhook_accepted
          ? data.metrics.proofgate_webhook_accepted.values.count
          : null,
        signatureRejected: data.metrics.proofgate_signature_rejected
          ? data.metrics.proofgate_signature_rejected.values.count
          : null,
        rateLimited: data.metrics.proofgate_rate_limited ? data.metrics.proofgate_rate_limited.values.count : null,
        webhookP95: data.metrics['http_req_duration{endpoint:webhook}']
          ? data.metrics['http_req_duration{endpoint:webhook}'].values['p(95)']
          : null,
        webhookErrorRate: data.metrics['http_req_failed{endpoint:webhook}']
          ? data.metrics['http_req_failed{endpoint:webhook}'].values.rate
          : null,
      },
      null,
      2,
    ),
  };
}
