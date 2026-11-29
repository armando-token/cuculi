#!/usr/bin/env node
/**
 * Out-of-process HTTP/TCP test doubles for Antropic_Apps E2E suite.
 * Zero external npm dependencies (Node 22+ built-ins only).
 *
 * Modes:
 *   --mode ai-provider   Mock Google/OpenAI/Anthropic/Ollama/MLX HTTP & SSE endpoint
 *   --mode updater-cdn   Static Tauri updater feed (latest.json + release tarballs)
 *   --mode egress-trap   TCP/HTTP trap listener asserting 0 unauthorized egress calls
 *   --self-test          Run internal smoke verification of all 3 modes
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const DEFAULT_APPSPEC_V1 = {
  specVersion: 1,
  archetype: 'review-table',
  entity: 'records',
  fields: [
    { id: 'category', kind: 'text', label: 'Category', editable: false },
    { id: 'amountMinor', kind: 'money', currency: 'USD', scale: 2, label: 'Amount', editable: false },
    { id: 'status', kind: 'enum', values: ['new', 'approved', 'hold'], label: 'Status', editable: true },
    { id: 'note', kind: 'text', label: 'Note', editable: true },
  ],
  views: [
    {
      id: 'ledger',
      component: 'ReviewTable',
      columns: ['category', 'amountMinor', 'status', 'note'],
      filter: { field: 'category', operator: 'equals', optional: true },
      footer: { aggregate: 'sum', field: 'amountMinor', scope: 'filtered' },
    },
  ],
  actions: [
    { id: 'update_record', kind: 'update', fields: ['status', 'note'] },
  ],
};

function appendJsonl(logPath, obj) {
  if (!logPath) return;
  fs.mkdirSync(path.dirname(logPath), { recursive: true });
  fs.appendFileSync(logPath, JSON.stringify(obj) + '\n', 'utf8');
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

const SENSITIVE_HEADER_KEYS = new Set([
  'authorization',
  'x-api-key',
  'x-goog-api-key',
  'proxy-authorization',
  'cookie',
]);

export function sanitizeUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return rawUrl;
  return rawUrl.replace(/([?&](?:key|api_key|token|access_token)=)[^&\s]+/gi, '$1[REDACTED]');
}

export function sanitizeHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const lk = k.toLowerCase();
    out[lk] = SENSITIVE_HEADER_KEYS.has(lk) ? '[REDACTED]' : v;
  }
  return out;
}

export function hasAuthHeader(headers, rawUrl = '') {
  for (const [k, v] of Object.entries(headers || {})) {
    const lk = k.toLowerCase();
    if (SENSITIVE_HEADER_KEYS.has(lk) && v !== undefined && String(v).trim() !== '') {
      return true;
    }
  }
  if (typeof rawUrl === 'string' && /[?&](?:key|api_key|token|access_token)=[^&\s]+/i.test(rawUrl)) {
    return true;
  }
  return false;
}

export function summarizeLogFile(logPath) {
  const entries = [];
  if (logPath && fs.existsSync(logPath)) {
    const raw = fs.readFileSync(logPath, 'utf8').trim();
    if (raw) {
      for (const line of raw.split('\n')) {
        if (!line.trim()) continue;
        try {
          entries.push(JSON.parse(line));
        } catch {
          // ignore partial trailing line
        }
      }
    }
  }
  const statusCounts = {};
  const requestIds = [];
  const urls = new Set();
  const scenarios = {};
  let authHeaderPresentCount = 0;
  for (const e of entries) {
    if (e.status_code !== undefined) {
      const k = String(e.status_code);
      statusCounts[k] = (statusCounts[k] || 0) + 1;
    }
    if (e.request_id) requestIds.push(e.request_id);
    if (e.url) urls.add(e.url);
    if (e.scenario) {
      scenarios[e.scenario] = (scenarios[e.scenario] || 0) + 1;
    }
    if (e.auth_header_present) authHeaderPresentCount += 1;
  }
  return {
    log_path: logPath || null,
    total_events: entries.length,
    status_counts: statusCounts,
    auth_header_present_count: authHeaderPresentCount,
    urls: Array.from(urls).sort(),
    request_ids: requestIds,
    scenarios,
  };
}

function buildProviderPayload(provider, contentObj, usageMode = 'normal') {
  const contentText = typeof contentObj === 'string' ? contentObj : JSON.stringify(contentObj);
  const usage =
    usageMode === 'null'
      ? null
      : {
          prompt_tokens: 120,
          completion_tokens: 45,
          total_tokens: 165,
          cached_tokens: 32,
          cache_creation_tokens: 0,
          reasoning_tokens: 12,
          input_tokens: 120,
          output_tokens: 45,
          cache_read_input_tokens: 32,
          cache_creation_input_tokens: 0,
        };

  if (provider === 'anthropic') {
    const res = {
      id: 'msg_e2e_001',
      type: 'message',
      role: 'assistant',
      model: 'claude-sonnet-mock',
      content: [{ type: 'text', text: contentText }],
      stop_reason: 'end_turn',
    };
    if (usage) {
      res.usage = {
        input_tokens: 120,
        output_tokens: 45,
        cache_read_input_tokens: 32,
        cache_creation_input_tokens: 0,
      };
    }
    return res;
  }

  if (provider === 'google') {
    const res = {
      candidates: [
        {
          content: { role: 'model', parts: [{ text: contentText }] },
          finishReason: 'STOP',
        },
      ],
    };
    if (usage) {
      res.usageMetadata = {
        promptTokenCount: 120,
        candidatesTokenCount: 45,
        totalTokenCount: 165,
        cachedContentTokenCount: 32,
      };
    }
    return res;
  }

  if (provider === 'ollama') {
    const res = {
      model: 'qwen2.5-coder:3b',
      created_at: new Date().toISOString(),
      message: { role: 'assistant', content: contentText },
      done: true,
      done_reason: 'stop',
    };
    if (usage) {
      res.prompt_eval_count = 120;
      res.eval_count = 45;
    }
    return res;
  }

  // Default: openai / openai-compat / mlx
  const res = {
    id: 'chatcmpl_e2e_001',
    object: 'chat.completion',
    created: Math.floor(Date.now() / 1000),
    model: provider === 'mlx' ? 'mlx-community/qwen2.5-coder-3b' : 'gpt-4o-mini-mock',
    choices: [
      {
        index: 0,
        message: { role: 'assistant', content: contentText },
        finish_reason: 'stop',
      },
    ],
  };
  if (usage) {
    res.usage = {
      prompt_tokens: 120,
      completion_tokens: 45,
      total_tokens: 165,
      prompt_tokens_details: { cached_tokens: 32 },
      completion_tokens_details: { reasoning_tokens: 12 },
    };
  }
  return res;
}

export function createAiProviderServer(options = {}) {
  const {
    host = '127.0.0.1',
    port = 0,
    logPath = null,
    scenario: initialScenario = 'ok-json',
    provider = 'openai',
    retryAfter = 1,
    failCount = 1,
    hangMs: initialHangMs = 5000,
    responsePayload = DEFAULT_APPSPEC_V1,
  } = options;

  let currentScenario = initialScenario;
  let currentHangMs = Number(initialHangMs) || 5000;
  let requestSeq = 0;
  let transientFailuresRemaining = failCount;
  const activeTimers = new Set();

  const server = http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'access-control-allow-origin': '*',
        'access-control-allow-headers': 'content-type, authorization, x-e2e-scenario, x-api-key, anthropic-version',
        'access-control-allow-methods': 'GET, POST, OPTIONS',
      });
      res.end();
      return;
    }

    const reqId = `req_${++requestSeq}_${crypto.randomBytes(4).toString('hex')}`;
    const rawBody = await readBody(req);
    const bodyText = rawBody.toString('utf8');
    const bodySha256 = crypto.createHash('sha256').update(rawBody).digest('hex');
    const authHeaderPresent = hasAuthHeader(req.headers, req.url);
    const rawAuthorization = req.headers?.authorization;
    const headers = sanitizeHeaders(req.headers);
    const safeUrl = sanitizeUrl(req.url);

    let parsedBody = null;
    try {
      parsedBody = bodyText ? JSON.parse(bodyText) : null;
    } catch {
      parsedBody = null;
    }

    const activeScenario = headers['x-e2e-scenario'] || currentScenario;
    const urlPath = (req.url || '/').split('?')[0];

    const recordLog = (statusCode, extra = {}) => {
      appendJsonl(logPath, {
        timestamp: new Date().toISOString(),
        request_id: reqId,
        mode: 'ai-provider',
        provider,
        method: req.method,
        url: safeUrl,
        headers,
        auth_header_present: authHeaderPresent,
        body: bodyText,
        body_sha256: bodySha256,
        scenario: activeScenario,
        status_code: statusCode,
        ...extra,
      });
    };

    // Optional test-control endpoint to swap scenarios mid-test
    if (req.method === 'POST' && urlPath === '/__control') {
      if (parsedBody && parsedBody.scenario) {
        currentScenario = parsedBody.scenario;
      }
      if (parsedBody && typeof parsedBody.failCount === 'number') {
        transientFailuresRemaining = parsedBody.failCount;
      }
      if (parsedBody && typeof parsedBody.hangMs === 'number') {
        currentHangMs = parsedBody.hangMs;
      }
      res.writeHead(200, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
      res.end(JSON.stringify({ ok: true, scenario: currentScenario, failCount: transientFailuresRemaining, hangMs: currentHangMs }));
      return;
    }

    if (activeScenario === 'timeout') {
      const hangDuration = headers['x-e2e-hang-ms'] ? Number(headers['x-e2e-hang-ms']) : currentHangMs;
      recordLog(504, { timeout_hang_ms: hangDuration });
      const timer = setTimeout(() => {
        activeTimers.delete(timer);
        if (!res.writableEnded && !res.destroyed) {
          res.writeHead(504, { 'content-type': 'application/json', 'x-request-id': reqId, 'access-control-allow-origin': '*' });
          res.end(JSON.stringify({ error: { message: 'Gateway timeout', code: 504 } }));
        }
      }, Math.max(0, hangDuration));
      activeTimers.add(timer);
      req.on('close', () => {
        clearTimeout(timer);
        activeTimers.delete(timer);
      });
      return;
    }

    // Discovery / model list endpoints
    if (req.method === 'GET' && (urlPath === '/v1/models' || urlPath === '/api/tags' || urlPath === '/v1beta/models')) {
      recordLog(200);
      res.writeHead(200, { 'content-type': 'application/json', 'x-request-id': reqId, 'access-control-allow-origin': '*' });
      if (urlPath === '/api/tags') {
        res.end(
          JSON.stringify({
            models: [
              {
                name: 'qwen2.5-coder:3b',
                digest: 'sha256:e2e00000000000000000000000000000000000000000000000000000000003b0',
                size: 1920000000,
                details: { quantization_level: 'Q4_K_M', parameter_size: '3B' },
              },
            ],
          })
        );
        return;
      }
      res.end(
        JSON.stringify({
          object: 'list',
          data: [
            { id: 'gpt-4o-mini-mock', object: 'model', context_window: 128000, max_output_tokens: 16384 },
            { id: 'gemini-2.5-flash-mock', object: 'model', context_window: 1000000, max_output_tokens: 8192 },
          ],
        })
      );
      return;
    }

    // Error scenarios
    if (activeScenario === 'http-401' || activeScenario === 'echo-auth-error') {
      recordLog(401);
      res.writeHead(401, { 'content-type': 'application/json', 'x-request-id': reqId, 'access-control-allow-origin': '*' });
      const errDetail =
        activeScenario === 'echo-auth-error'
          ? `Unauthorized header: ${rawAuthorization || 'none'}`
          : 'Invalid API key';
      res.end(JSON.stringify({ error: { message: errDetail, type: 'authentication_error', code: 401 } }));
      return;
    }

    if (activeScenario === 'http-403') {
      recordLog(403);
      res.writeHead(403, { 'content-type': 'application/json', 'x-request-id': reqId, 'access-control-allow-origin': '*' });
      res.end(JSON.stringify({ error: { message: 'Forbidden', type: 'permission_error', code: 403 } }));
      return;
    }

    if (activeScenario === 'http-429' || (activeScenario === 'rate-limit-then-ok' && transientFailuresRemaining > 0)) {
      if (activeScenario === 'rate-limit-then-ok') transientFailuresRemaining--;
      recordLog(429);
      res.writeHead(429, {
        'content-type': 'application/json',
        'retry-after': String(retryAfter),
        'x-request-id': reqId,
        'access-control-allow-origin': '*',
      });
      res.end(JSON.stringify({ error: { message: 'Rate limit exceeded', type: 'rate_limit_error', code: 429 } }));
      return;
    }

    if (activeScenario === 'http-500') {
      recordLog(500);
      res.writeHead(500, { 'content-type': 'application/json', 'x-request-id': reqId, 'access-control-allow-origin': '*' });
      res.end(JSON.stringify({ error: { message: `Internal error echoing body=${bodyText.slice(0, 64)}`, code: 500 } }));
      return;
    }

    if (activeScenario === 'http-503' || (activeScenario === 'transient-503-then-ok' && transientFailuresRemaining > 0)) {
      if (activeScenario === 'transient-503-then-ok') transientFailuresRemaining--;
      recordLog(503);
      res.writeHead(503, { 'content-type': 'application/json', 'x-request-id': reqId, 'access-control-allow-origin': '*' });
      res.end(JSON.stringify({ error: { message: 'Service temporarily unavailable', code: 503 } }));
      return;
    }

    if (activeScenario === 'invalid-json') {
      recordLog(200, { invalid_json: true });
      res.writeHead(200, { 'content-type': 'application/json', 'x-request-id': reqId, 'access-control-allow-origin': '*' });
      res.end('{not-valid-json');
      return;
    }

    const wantsStream =
      activeScenario === 'ok-sse' ||
      activeScenario === 'mid-stream-abort' ||
      (parsedBody && parsedBody.stream === true);

    if (activeScenario === 'mid-stream-abort') {
      recordLog(200, { aborted_mid_stream: true });
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'cache-control': 'no-cache',
        'x-request-id': reqId,
        'access-control-allow-origin': '*',
      });
      res.write(`data: ${JSON.stringify({ id: reqId, choices: [{ delta: { content: '{"specVersion":' } }] })}\n\n`);
      setTimeout(() => {
        if (!res.destroyed) res.destroy(new Error('Simulated mid-stream abort'));
      }, 25);
      return;
    }

    if (wantsStream) {
      recordLog(200, { stream: true });
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'cache-control': 'no-cache',
        'x-request-id': reqId,
        'access-control-allow-origin': '*',
      });
      const text = JSON.stringify(responsePayload);
      const mid = Math.floor(text.length / 2);
      res.write(`data: ${JSON.stringify({ id: reqId, choices: [{ delta: { content: text.slice(0, mid) } }] })}\n\n`);
      res.write(`data: ${JSON.stringify({ id: reqId, choices: [{ delta: { content: text.slice(mid) }, finish_reason: 'stop' }], usage: { prompt_tokens: 120, completion_tokens: 45, total_tokens: 165 } })}\n\n`);
      res.write('data: [DONE]\n\n');
      res.end();
      return;
    }

    const usageMode = activeScenario === 'missing-usage' ? 'null' : 'normal';
    const payload = buildProviderPayload(provider, responsePayload, usageMode);
    recordLog(200);
    res.writeHead(200, { 'content-type': 'application/json', 'x-request-id': reqId, 'access-control-allow-origin': '*' });
    res.end(JSON.stringify(payload));
  });

  return {
    server,
    start: () =>
      new Promise((resolve) => {
        server.listen(port, host, () => resolve(server.address()));
      }),
    stop: () =>
      new Promise((resolve) => {
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
        server.close(() => resolve());
      }),
  };
}

export function createUpdaterCdnServer(options = {}) {
  const {
    host = '127.0.0.1',
    port = 0,
    logPath = null,
    rootDir = null,
    latestJsonPath = null,
    scenario = 'ok',
  } = options;

  const server = http.createServer((req, res) => {
    const reqPath = decodeURIComponent((req.url || '/').split('?')[0]);
    const authHeaderPresent = hasAuthHeader(req.headers, req.url);
    const headers = sanitizeHeaders(req.headers);

    const recordLog = (statusCode) => {
      appendJsonl(logPath, {
        timestamp: new Date().toISOString(),
        mode: 'updater-cdn',
        method: req.method,
        url: sanitizeUrl(req.url),
        headers,
        auth_header_present: authHeaderPresent,
        status_code: statusCode,
      });
    };

    if (scenario === 'offline-503') {
      recordLog(503);
      res.writeHead(503, { 'content-type': 'text/plain' });
      res.end('Updater CDN unavailable');
      return;
    }

    if ((reqPath === '/latest.json' || reqPath === '/channels/private-alpha/latest.json') && latestJsonPath && fs.existsSync(latestJsonPath)) {
      const data = fs.readFileSync(latestJsonPath);
      recordLog(200);
      res.writeHead(200, {
        'content-type': 'application/json',
        'content-length': String(data.length),
        'cache-control': 'no-cache',
      });
      res.end(data);
      return;
    }

    if (rootDir) {
      const cleanRel = reqPath.replace(/^\/+/, '');
      const resolvedRoot = path.resolve(rootDir);
      const target = path.resolve(resolvedRoot, cleanRel);
      if (!target.startsWith(resolvedRoot + path.sep) && target !== resolvedRoot) {
        recordLog(403);
        res.writeHead(403);
        res.end('Forbidden');
        return;
      }
      if (fs.existsSync(target) && fs.statSync(target).isFile()) {
        const data = fs.readFileSync(target);
        const ext = path.extname(target).toLowerCase();
        const ct =
          ext === '.json'
            ? 'application/json'
            : ext === '.gz' || ext === '.tar'
              ? 'application/gzip'
              : 'application/octet-stream';
        recordLog(200);
        res.writeHead(200, {
          'content-type': ct,
          'content-length': String(data.length),
          'cache-control': ext === '.json' ? 'no-cache' : 'public, max-age=31536000, immutable',
        });
        res.end(data);
        return;
      }
    }

    recordLog(404);
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('Not found');
  });

  return {
    server,
    start: () =>
      new Promise((resolve) => {
        server.listen(port, host, () => resolve(server.address()));
      }),
    stop: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

export function createEgressTrapServer(options = {}) {
  const { host = '127.0.0.1', port = 0, logPath = null } = options;

  const server = http.createServer((req, res) => {
    appendJsonl(logPath, {
      timestamp: new Date().toISOString(),
      mode: 'egress-trap',
      event: 'http_request',
      method: req.method,
      url: sanitizeUrl(req.url),
      headers: sanitizeHeaders(req.headers),
      auth_header_present: hasAuthHeader(req.headers, req.url),
    });
    res.writeHead(403, { 'content-type': 'text/plain' });
    res.end('Egress forbidden by E2E trap');
  });

  server.on('connection', (socket) => {
    appendJsonl(logPath, {
      timestamp: new Date().toISOString(),
      mode: 'egress-trap',
      event: 'tcp_connection',
      remoteAddress: socket.remoteAddress,
      remotePort: socket.remotePort,
    });
  });

  return {
    server,
    start: () =>
      new Promise((resolve) => {
        server.listen(port, host, () => resolve(server.address()));
      }),
    stop: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

const BOOLEAN_FLAGS = new Set(['self-test']);
const VALUE_FLAGS = new Set([
  'mode',
  'host',
  'port',
  'log',
  'scenario',
  'provider',
  'retry-after',
  'fail-count',
  'hang-ms',
  'summary-out',
  'response-file',
  'root',
  'latest-json',
]);
const AI_SCENARIOS = new Set([
  'ok-json',
  'ok-sse',
  'http-401',
  'echo-auth-error',
  'http-403',
  'http-429',
  'rate-limit-then-ok',
  'http-500',
  'http-503',
  'transient-503-then-ok',
  'invalid-json',
  'mid-stream-abort',
  'missing-usage',
  'timeout',
]);
const CDN_SCENARIOS = new Set(['ok', 'offline-503']);

function parseCliArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) {
      console.error(`Unexpected positional argument: ${a}`);
      process.exit(2);
    }
    const k = a.slice(2);
    if (BOOLEAN_FLAGS.has(k)) {
      args.selfTest = true;
    } else if (VALUE_FLAGS.has(k)) {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('--')) {
        console.error(`Missing value for flag --${k}`);
        process.exit(2);
      }
      args[k] = argv[++i];
    } else {
      console.error(`Unknown CLI flag: --${k}`);
      process.exit(2);
    }
  }
  return args;
}

async function runSelfTest() {
  const tmpDir = fs.mkdtempSync(path.join(process.env.TMPDIR || '/tmp', 'http_doubles_selftest_'));
  try {
    const aiLog = path.join(tmpDir, 'ai.jsonl');
    const ai = createAiProviderServer({ logPath: aiLog, scenario: 'rate-limit-then-ok', failCount: 1, retryAfter: 1 });
    const aiAddr = await ai.start();

    const r1 = await fetch(`http://127.0.0.1:${aiAddr.port}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'gpt-4o-mini-mock', messages: [] }),
    });
    assert.equal(r1.status, 429);
    assert.equal(r1.headers.get('retry-after'), '1');

    const r2 = await fetch(`http://127.0.0.1:${aiAddr.port}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'gpt-4o-mini-mock', messages: [] }),
    });
    assert.equal(r2.status, 200);
    const j2 = await r2.json();
    assert.equal(j2.usage.prompt_tokens, 120);

    const r3 = await fetch(`http://127.0.0.1:${aiAddr.port}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-e2e-scenario': 'missing-usage' },
      body: JSON.stringify({ model: 'gpt-4o-mini-mock' }),
    });
    const j3 = await r3.json();
    assert.equal(j3.usage, undefined);

    const r4 = await fetch(`http://127.0.0.1:${aiAddr.port}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'authorization': 'Bearer sk-selftest-secret-9999',
        'x-api-key': 'AIzaSelfTestKey9999',
        'x-e2e-scenario': 'ok-sse',
      },
      body: JSON.stringify({ stream: true }),
    });
    assert.equal(r4.status, 200);
    const sseText = await r4.text();
    assert.ok(sseText.includes('data: [DONE]'));

    const r5 = await fetch(`http://127.0.0.1:${aiAddr.port}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-e2e-scenario': 'timeout',
        'x-e2e-hang-ms': '60',
      },
      body: JSON.stringify({ model: 'gpt-4o-mini-mock' }),
    });
    assert.equal(r5.status, 504);

    await ai.stop();
    const aiRawLog = fs.readFileSync(aiLog, 'utf8');
    assert.equal(aiRawLog.includes('sk-selftest-secret-9999'), false, 'raw authorization header must never be logged');
    assert.equal(aiRawLog.includes('AIzaSelfTestKey9999'), false, 'raw x-api-key header must never be logged');
    const aiLines = aiRawLog.trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(aiLines.length, 5);
    assert.equal(aiLines[3].headers.authorization, '[REDACTED]');
    assert.equal(aiLines[3].headers['x-api-key'], '[REDACTED]');
    assert.equal(aiLines[3].auth_header_present, true);
    assert.equal(aiLines[0].auth_header_present, false);
    const summary = summarizeLogFile(aiLog);
    assert.equal(summary.total_events, 5);
    assert.equal(summary.auth_header_present_count, 1);

    // Updater CDN check
    const cdnRoot = path.join(tmpDir, 'cdn');
    fs.mkdirSync(cdnRoot, { recursive: true });
    const latestFile = path.join(cdnRoot, 'latest.json');
    fs.writeFileSync(latestFile, JSON.stringify({ version: '0.1.0', platforms: { 'darwin-aarch64': { signature: 'sig-inline' } } }));
    const cdnLog = path.join(tmpDir, 'cdn.jsonl');
    const cdn = createUpdaterCdnServer({ rootDir: cdnRoot, latestJsonPath: latestFile, logPath: cdnLog });
    const cdnAddr = await cdn.start();
    const c1 = await fetch(`http://127.0.0.1:${cdnAddr.port}/channels/private-alpha/latest.json`);
    assert.equal(c1.status, 200);
    const cj = await c1.json();
    assert.equal(cj.platforms['darwin-aarch64'].signature, 'sig-inline');
    await cdn.stop();

    // Egress trap check
    const trapLog = path.join(tmpDir, 'trap.jsonl');
    const trap = createEgressTrapServer({ logPath: trapLog });
    const trapAddr = await trap.start();
    const t1 = await fetch(`http://127.0.0.1:${trapAddr.port}/leak`);
    assert.equal(t1.status, 403);
    await trap.stop();
    const trapLines = fs.readFileSync(trapLog, 'utf8').trim().split('\n');
    assert.ok(trapLines.length >= 2); // tcp_connection + http_request

    // Unknown CLI flag and unknown scenario validation
    const selfPath = fileURLToPath(import.meta.url);
    const badFlagRes = spawnSync(
      process.execPath,
      [selfPath, '--mode', 'ai-provider', '--fault', 'bad'],
      { encoding: 'utf8' }
    );
    assert.equal(badFlagRes.status, 2);

    const badScenarioRes = spawnSync(
      process.execPath,
      [selfPath, '--mode', 'ai-provider', '--scenario', 'unknown-scenario'],
      { encoding: 'utf8' }
    );
    assert.equal(badScenarioRes.status, 2);

    console.log('SELF_TEST_OK: ai-provider, updater-cdn, egress-trap verified');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  const args = parseCliArgs(process.argv.slice(2));
  if (args.selfTest) {
    await runSelfTest();
    return;
  }

  const mode = args.mode;
  const host = args.host || '127.0.0.1';
  const port = args.port !== undefined ? Number(args.port) : 0;
  const logPath = args.log || null;

  let srv;
  if (mode === 'ai-provider') {
    const scenario = args.scenario || 'ok-json';
    if (!AI_SCENARIOS.has(scenario)) {
      console.error(`Unknown ai-provider scenario: ${scenario}`);
      process.exit(2);
    }
    let responsePayload = DEFAULT_APPSPEC_V1;
    if (args['response-file']) {
      responsePayload = JSON.parse(fs.readFileSync(args['response-file'], 'utf8'));
    }
    srv = createAiProviderServer({
      host,
      port,
      logPath,
      scenario,
      provider: args.provider || 'openai',
      retryAfter: args['retry-after'] ? Number(args['retry-after']) : 1,
      failCount: args['fail-count'] ? Number(args['fail-count']) : 1,
      hangMs: args['hang-ms'] ? Number(args['hang-ms']) : 5000,
      responsePayload,
    });
  } else if (mode === 'updater-cdn') {
    const scenario = args.scenario || 'ok';
    if (!CDN_SCENARIOS.has(scenario)) {
      console.error(`Unknown updater-cdn scenario: ${scenario}`);
      process.exit(2);
    }
    srv = createUpdaterCdnServer({
      host,
      port,
      logPath,
      rootDir: args.root || null,
      latestJsonPath: args['latest-json'] || null,
      scenario,
    });
  } else if (mode === 'egress-trap') {
    srv = createEgressTrapServer({ host, port, logPath });
  } else {
    console.error('Usage: http_doubles.mjs --mode <ai-provider|updater-cdn|egress-trap> --port <port> [--log <path>] [--summary-out <path>] [--scenario <name>] [--hang-ms <ms>] | --self-test');
    process.exit(2);
  }

  const addr = await srv.start();
  console.log(`READY mode=${mode} host=${addr.address} port=${addr.port}`);

  const summaryOut = args['summary-out'] || null;
  const writeSummary = () => {
    if (!summaryOut) return;
    fs.mkdirSync(path.dirname(summaryOut), { recursive: true });
    fs.writeFileSync(summaryOut, JSON.stringify({ mode, ...summarizeLogFile(logPath) }, null, 2) + '\n', 'utf8');
  };

  const shutdown = async () => {
    await srv.stop();
    writeSummary();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);
if (isMain) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
