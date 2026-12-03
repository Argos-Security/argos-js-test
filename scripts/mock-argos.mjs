// Local stand-in for the Argos ingestion API.
//
// The demo runs the *real* `argos-sdk` against this server so the whole flow
// is reproducible offline: the SDK sends a v2 payload, this server returns an
// ALLOW/BLOCK verdict, and the SDK's Express middleware enforces it.
//
// It is deliberately simple: it classifies the request text with a few attack
// signatures. It is NOT the Argos detection engine and proves nothing about
// the hosted service's accuracy.
//
// Usage:
//   node scripts/mock-argos.mjs [port]

import http from 'node:http';

const port = Number(process.argv[2] || process.env.MOCK_ARGOS_PORT || 3199);
const ENV_ID = '00000000-0000-0000-0000-000000000000';

const blockedIps = new Set();

function classify(text) {
  const s = String(text).toLowerCase();
  if (
    s.includes("' or 1=1") ||
    s.includes('%27%20or%201%3d1') ||
    /\bor\s+1\s*=\s*1\b/.test(s) ||
    s.includes('union select') ||
    s.includes('drop table') ||
    /\bselect\b.+\bfrom\b/.test(s)
  ) {
    return 'sql_injection';
  }
  if (s.includes('<script') || s.includes('onerror=') || s.includes('<img')) {
    return 'xss';
  }
  if (s.includes('../') || s.includes('..\\')) {
    return 'path_traversal';
  }
  return null;
}

function json(res, status, body) {
  const encoded = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(encoded),
  });
  res.end(encoded);
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => (data += chunk));
    req.on('end', () => resolve(data));
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${port}`);
  const path = url.pathname;

  if (req.method === 'GET' && path === '/api/v1/me') {
    return json(res, 200, { environment_id: ENV_ID });
  }

  if (req.method === 'GET' && path === '/api/v1/spec') {
    return json(res, 200, {
      spec: {
        openapi: '3.0.0',
        paths: {
          '/api/todos': {
            get: { responses: { 200: { description: 'ok' } } },
            post: { responses: { 200: { description: 'ok' } } },
          },
          '/api/todos/search': {
            get: { responses: { 200: { description: 'ok' } } },
          },
        },
      },
    });
  }

  if (req.method === 'GET' && path === '/api/v1/admin/blocklist/ip/check') {
    const ip = url.searchParams.get('ip') || '';
    const blocked = blockedIps.has(ip);
    return json(res, 200, {
      blocked,
      reason: blocked ? 'auto_blocked_by_demo' : '',
    });
  }

  if (req.method === 'POST' && path === '/api/v1/admin/blocklist') {
    const raw = await readBody(req);
    try {
      const entry = JSON.parse(raw);
      if (entry.type === 'ip' && entry.value) blockedIps.add(entry.value);
    } catch {
      /* ignore malformed */
    }
    return json(res, 200, { id: `blk_${blockedIps.size}`, ok: true });
  }

  if (req.method === 'GET' && path === '/api/v1/admin/blocklist') {
    return json(
      res,
      200,
      [...blockedIps].map((ip) => ({ id: `blk_${ip}`, type: 'ip', value: ip })),
    );
  }

  if (req.method === 'POST' && path === '/api/v1/ingest') {
    if (!req.headers['x-api-key']) {
      return json(res, 401, { error: 'missing X-API-Key' });
    }
    const raw = await readBody(req);
    let packet;
    try {
      packet = JSON.parse(raw);
    } catch {
      return json(res, 400, { error: 'invalid JSON' });
    }

    const payload = packet.payload || {};
    const event = payload.event || {};
    const missing = !event.type || !event.method || !event.path
      ? 'event.type/method/path'
      : !(payload.actor && payload.actor.ip)
        ? 'actor.ip'
        : null;
    if (missing) {
      return json(res, 400, { error: `missing required field: ${missing}` });
    }

    const haystack = JSON.stringify(payload.data || {});
    const attack = classify(haystack) || classify(event.path);
    if (attack) {
      const reason =
        attack === 'sql_injection'
          ? 'sql_injection detected (mock)'
          : attack === 'xss'
            ? 'xss detected (mock)'
            : 'path_traversal detected (mock)';
      return json(res, 403, {
        event_id: `evt_${Date.now()}`,
        verdict: 'BLOCK',
        anomaly_score: 0.97,
        reason,
      });
    }

    return json(res, 200, {
      event_id: `evt_${Date.now()}`,
      verdict: 'ALLOW',
      anomaly_score: 0.01,
    });
  }

  json(res, 404, { error: 'not found', path });
});

server.listen(port, '127.0.0.1', () => {
  console.log(`[mock-argos] listening on http://127.0.0.1:${port}`);
});
