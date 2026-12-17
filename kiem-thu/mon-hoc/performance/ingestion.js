import http from 'k6/http';
import { check, sleep, fail } from 'k6';
import { Rate, Counter } from 'k6/metrics';

// Proposed course thresholds; not an existing product SLO.
const businessErrors = new Rate('business_errors');
const ingestionRequests = new Counter('ingestion_requests');
const base = __ENV.BASE_URL || 'http://127.0.0.1:8765';
const vus = Number(__ENV.VUS || 5);
export const options = {
  vus, duration: __ENV.DURATION || '30s',
  summaryTrendStats: ['avg', 'min', 'med', 'max', 'p(90)', 'p(95)'],
  thresholds: {
    'http_req_duration{workload:ingest}': ['p(95)<500'],
    'http_req_failed{workload:ingest}': ['rate<0.01'],
    business_errors: ['rate<0.01'],
  },
};
function uuid() {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
    const r = Math.floor(Math.random() * 16);
    return (c === 'x' ? r : (r & 3) | 8).toString(16);
  });
}
export function setup() {
  if (!/^http:\/\/(127\.0\.0\.1|localhost):\d+$/.test(base)) {
    fail('Use a dedicated local test server');
  }
  if (!Number.isInteger(vus) || vus < 1 || vus > 20) fail('VUS must be 1..20');
  if (!/^(?:[1-9]|[1-9][0-9]|1[01][0-9]|120)s$/.test(__ENV.DURATION || '30s')) {
    fail('DURATION must be 1s..120s');
  }
  const tokens = [];
  for (let i = 0; i < vus; i++) {
    const res = http.post(`${base}/api/v1/devices/register`, JSON.stringify({
      external_id: `k6-course-${uuid()}`, name: 'Synthetic load device', os: 'Linux',
      os_version: 'test', kernel: 'test', architecture: 'x86_64',
    }), { headers: { 'Content-Type': 'application/json' }, tags: { workload: 'setup' } });
    if (res.status !== 201) fail(`Registration failed: ${res.status}`);
    const token = res.json('token');
    if (typeof token !== 'string' || !token) fail('Missing device token');
    tokens.push(token);
  }
  return { tokens };
}
export default function (data) {
  const now = new Date().toISOString();
  const event = { id: uuid(), schema_version: 1, timestamp: now,
    event_type: 'process.started', source: 'process_collector', severity_hint: 'normal',
    data: { pid: 4242, ppid: 1, name: 'python', executable: '/usr/bin/python3',
      user: 'student', command_line: ['python3', 'course_load.py'], started_at: now }, metadata: {} };
  ingestionRequests.add(1);
  const res = http.post(`${base}/api/v1/telemetry/events`, JSON.stringify({ events: [event] }), {
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${data.tokens[__VU - 1]}` },
    tags: { workload: 'ingest' },
  });
  let correct = false;
  try { correct = res.status === 202 && res.json('accepted') === 1 && res.json('duplicates') === 0; }
  catch (_) { correct = false; }
  check(res, { '202 and exactly one accepted': () => correct });
  businessErrors.add(!correct);
  sleep(0.2); // Closed workload with think time; not a capacity/saturation benchmark.
}
export function handleSummary(data) {
  const metrics = data.metrics;
  const duration = metrics['http_req_duration{workload:ingest}'];
  const errors = metrics['http_req_failed{workload:ingest}'];
  const n = metrics.iterations ? metrics.iterations.values.count : 0;
  const rate = metrics.ingestion_requests ? metrics.ingestion_requests.values.rate : 0;
  const p95 = duration ? duration.values['p(95)'] : null;
  const errorPct = errors ? 100 * errors.values.rate : null;
  const thresholds = Object.entries(metrics).flatMap(([name, metric]) =>
    Object.entries(metric.thresholds || {}).map(([rule, value]) => ({ name, rule, ok: value.ok })));
  const passed = thresholds.length > 0 && thresholds.every(t => t.ok);
  const content = { scope: 'synthetic process.started ingestion, batch=1, closed workload',
    workload: { vus, duration: __ENV.DURATION || '30s', think_time_seconds: 0.2 },
    p95_ms: p95, completed_iterations: n, ingestion_requests_per_second: rate,
    http_error_percent: errorPct, thresholds, passed, k6: data };
  // No response bodies, Authorization headers or setup tokens are written here.
  const out = __ENV.REPORT_DIR || '.';
  const html = `<!doctype html><html lang="vi"><meta charset="utf-8"><title>AegisX k6</title>
    <style>body{font:18px system-ui;max-width:900px;margin:40px auto}td,th{padding:12px;border:1px solid #ccc}</style>
    <h1>AegisX ingestion workload</h1><p>VU=${vus}; duration=${content.workload.duration}; batch=1; think time=0.2s</p>
    <table><tr><th>p95 (ms)</th><th>Ingest requests/s</th><th>HTTP Error %</th><th>Thresholds</th></tr>
    <tr><td>${p95 ?? 'N/A'}</td><td>${rate}</td><td>${errorPct ?? 'N/A'}</td><td>${passed ? 'PASS' : 'FAIL'}</td></tr></table>
    <p>Throughput counts ingestion requests only; batch=1. Setup registration excluded from latency/error thresholds.
    Environment details must accompany this report. This closed workload does not establish maximum capacity.</p></html>`;
  return { [`${out}/summary.json`]: JSON.stringify(content, null, 2),
    [`${out}/report.html`]: html,
    stdout: `p95=${p95}ms; ingest requests/s=${rate}; HTTP errors=${errorPct}%; thresholds=${passed ? 'PASS' : 'FAIL'}\n` };
}
