# Argos SDK Express Demo — Vulnerable vs Protected

A small Express + SQLite todo app that exists to show one thing:

> The same app, the same request, the same vulnerable code — with the Argos
> SDK installed, the attack is stopped before the vulnerable handler runs.

It is intentionally vulnerable. **Local demo only. Do not deploy it.**

---

## Reproducible one-command demo

Requirements: Node.js 22 or newer, npm. CI runs Node 26. No Argos account, API key or network access is
needed for the default demo.

```bash
npm install
npm run demo
```

`npm run demo` does two passes and asserts the result of each:

1. **Vulnerable** (`DISABLE_ARGOS=true`) — SQL injection returns extra rows and
   the XSS / traversal payloads are stored.
2. **Protected** — the real `argos-sdk` Express middleware, pointed at a local
   mock ingestion API, returns `403` for the same three attacks.

### Actual output

```text
== resetting demo database

== vulnerable mode (DISABLE_ARGOS=true), port 3201
  PASS  normal search returns 200                      status=200
  PASS  SQLi returns all rows (vulnerable)             rows=2
  PASS  stored XSS accepted (vulnerable)               status=200
  PASS  path traversal accepted (vulnerable)           status=200

== protected mode (real argos-sdk → local mock), port 3202
  PASS  normal search still returns 200                status=200
  PASS  SQLi blocked                                   status=403
  PASS  XSS blocked                                    status=403
  PASS  path traversal blocked                         status=403

== 8 passed, 0 failed
```

The script exits non-zero if any expectation changes, so it is usable in CI
(`.github/workflows/demo.yml`).

A protected request looks like this:

```text
$ curl -i "localhost:3202/api/todos/search?q=%27%20OR%201%3D1%20--%20"
HTTP/1.1 403 Forbidden
Content-Type: application/json; charset=utf-8

{"error":"blocked","reason":"ingest_response"}
```

---

## What the demo actually consists of

| Piece | Role |
|---|---|
| `src/index.ts` | The Express app. Both modes use the same routes and the same vulnerable SQL query. |
| `scripts/demo.sh` | Starts both modes, sends the attacks, asserts before/after. |
| `scripts/mock-argos.mjs` | Local HTTP stand-in for the Argos **ingestion API**. The SDK sends it a v2 payload and it returns `ALLOW`/`BLOCK`. |
| `argos-sdk` (npm) | The real published SDK, including its Express middleware. |

The attacks:

| Attack | Request | Without Argos | With Argos |
|---|---|---|---|
| SQL injection | `GET /api/todos/search?q=' OR 1=1 -- ` | 200, all rows | 403 |
| Stored XSS payload | `POST /api/todos {"text":"<img src=x onerror=…>"}` | 200, stored | 403 |
| Path traversal payload | `POST /api/todos {"text":"../../../etc/passwd"}` | 200, stored | 403 |

The SQL injection is a **real** vulnerability: `src/index.ts` interpolates
`req.query.q` into the query. The other two are payload-detection
demonstrations (see below).

---

## Manual modes

### Vulnerable

```bash
npm run dev:vulnerable
# http://localhost:3001
```

### Protected against the hosted service

```bash
cp .env.example .env
# set ARGOS_API_KEY (and ARGOS_ENVIRONMENT_ID if your environment needs it)
npm run dev:protected
```

### Protected against the local mock

```bash
node scripts/mock-argos.mjs 3199
ARGOS_API_KEY=demo-key \
ARGOS_BASE_URL=http://127.0.0.1:3199 \
ARGOS_ENVIRONMENT_ID=00000000-0000-0000-0000-000000000000 \
ARGOS_TRUST_PROXY=1 \
npm run dev:protected
```

---

## Configuration

| Variable | Meaning |
|---|---|
| `PORT` | HTTP port (default `3001`) |
| `DISABLE_ARGOS=true` | Bypass the SDK entirely (vulnerable mode) |
| `ARGOS_API_KEY` | Required in protected mode; any non-empty value works with the mock |
| `ARGOS_BASE_URL` | SDK `baseURL`; point at the mock or a self-hosted gateway |
| `ARGOS_ENVIRONMENT_ID` | SDK `environmentId`; sent in metadata |
| `ARGOS_TRUST_PROXY=1` | Trust `X-Forwarded-For` from loopback (so each attack gets its own IP) |
| `ARGOS_MODE` | `sync` (blocks inline) or `async` |
| `AUTO_BLOCK_ON_DETECT` | `1`/`true` to auto-block the IP on `BLOCK` |
| `ARGOS_MAX_RETRIES` | Retry count; the demo sets `0` |

---

## What this demo proves

- With the SDK's Express middleware mounted before the routes, a request the
  ingestion API marks `BLOCK` never reaches the vulnerable handler.
- The SDK itself produces the `403`; the route is unchanged between modes.
- The auto-block path is exercised: the protected log shows
  `[Argos] Auto-blocked IP … after BLOCK verdict`.

## What this demo does **not** demonstrate

Be skeptical of the word "blocked" here:

- **The mock is not the Argos detection engine.** `scripts/mock-argos.mjs`
  classifies with a handful of regexes (`OR 1=1`, `<script`/`onerror=`, `../`).
  It proves the integration and enforcement path, not the hosted service's
  accuracy, false-positive rate or model quality.
- **No hosted-service test is run by default.** That requires a real
  `ARGOS_API_KEY` and network. The demo is offline by design.
- **Only SQL injection is a real exploit.** The XSS payload is stored but the
  script does not launch a browser to prove execution; the traversal payload
  is never used as a filesystem path. Those rows demonstrate payload detection,
  not exploitation.
- **No authentication or authorization is present.** The demo has no users,
  sessions, CSRF protection or rate limiting; it is not a production template.
- **The published `argos-sdk` version used here (1.1.6) has gaps** observed
  while building this demo:
  - its request headers do not include `X-Environment-ID` (environment id goes
    in metadata instead);
  - a `BLOCK` response from the middleware has no `X-Argos-Verdict` header and
    its reason is normalised to `ingest_response`;
  - the npm tarball does not ship the `.d.ts` files its `package.json`
    references, so consumers get no type declarations.

  This repository does not modify the SDK; the mock accepts the SDK's actual
  wire format.
- **No container, TLS, reverse proxy or deployment story** is included.

---

## Layout

```text
src/index.ts              Express app + intentionally vulnerable SQL
scripts/demo.sh           Before/after assertions
scripts/mock-argos.mjs    Local ingestion-API stand-in
public/index.html         Demo frontend
data/argos-demo.db        SQLite database (recreated by npm run demo)
```

## Safety / cleanup

- Never expose this app beyond localhost.
- `npm run demo` deletes and reseeds `data/argos-demo.db`.
- Logs go to `/tmp/argos-{vulnerable,protected,mock}.log`.

## License

MIT. See [LICENSE](LICENSE). Copyright (C) 2026 Argos-Security <contact@argossecops.com>.

The demo is deliberately vulnerable and must not be deployed. It is published
so the protection can be reproduced and inspected.
