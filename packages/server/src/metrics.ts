import { Counter, Gauge, Histogram, Registry, collectDefaultMetrics } from 'prom-client';

export interface Metrics {
  registry: Registry;
  scansTotal: Counter<'trigger_type' | 'gate_status'>;
  scanDuration: Histogram<'trigger_type'>;
  webhookTotal: Counter<'event' | 'outcome'>;
  verificationTotal: Counter<'status'>;
  outboxPending: Gauge;
  outboxTotal: Counter<'event_type' | 'outcome'>;
}

export interface MetricsOptions {
  /** Collect the default Node/process metrics (prefixed `proofgate_node_`). */
  collectDefault?: boolean;
}

/**
 * Prometheus metrics, all prefixed `proofgate_`.
 *
 * `proofgate_outbox_pending` is a gauge refreshed by the `/metrics` route from
 * the outbox table, so it can never drift away from reality.
 */
export function createMetrics(options: MetricsOptions = {}): Metrics {
  const registry = new Registry();
  registry.setDefaultLabels({ service: 'proofgate-server' });

  if (options.collectDefault !== false) {
    collectDefaultMetrics({ register: registry, prefix: 'proofgate_node_' });
  }

  const scansTotal = new Counter({
    name: 'proofgate_scans_total',
    help: 'Number of scans completed, by trigger type and gate status.',
    labelNames: ['trigger_type', 'gate_status'] as const,
    registers: [registry],
  });

  const scanDuration = new Histogram({
    name: 'proofgate_scan_duration_seconds',
    help: 'Wall-clock duration of an analysis run in seconds.',
    labelNames: ['trigger_type'] as const,
    buckets: [0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120],
    registers: [registry],
  });

  const webhookTotal = new Counter({
    name: 'proofgate_webhook_total',
    help: 'GitHub webhooks received, by event and outcome.',
    labelNames: ['event', 'outcome'] as const,
    registers: [registry],
  });

  const verificationTotal = new Counter({
    name: 'proofgate_verification_total',
    help: 'Sandbox verifications finished, by resulting status.',
    labelNames: ['status'] as const,
    registers: [registry],
  });

  const outboxPending = new Gauge({
    name: 'proofgate_outbox_pending',
    help: 'Outbox events currently waiting to be delivered.',
    registers: [registry],
  });

  const outboxTotal = new Counter({
    name: 'proofgate_outbox_total',
    help: 'Outbox events processed, by type and outcome.',
    labelNames: ['event_type', 'outcome'] as const,
    registers: [registry],
  });

  return { registry, scansTotal, scanDuration, webhookTotal, verificationTotal, outboxPending, outboxTotal };
}
