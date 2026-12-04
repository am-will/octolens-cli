#!/usr/bin/env node
// octolens — a shell-friendly client for the Octolens MCP server.
// Any agent that can run shell commands can use Octolens through this CLI,
// without configuring or installing an MCP connector.
//
// Zero dependencies. Node >= 18.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const VERSION = '0.1.0';
const DEFAULT_SERVER = 'https://app.octolens.com/api/mcp/v2';
const CLIENT_NAME = 'octolens-cli';
const PROTOCOL = '2025-06-18';
const TOOLS_TTL_MS = 60 * 60 * 1000;

const EXIT = { OK: 0, TOOL: 1, AUTH: 2, USAGE: 3, NETWORK: 4 };

class CliError extends Error {
  constructor(message, code = EXIT.TOOL, hint) {
    super(message);
    this.code = code;
    this.hint = hint;
  }
}

const err = (...a) => process.stderr.write(a.join(' ') + '\n');
const norm = (s) => String(s).toLowerCase().replace(/[-_]/g, '');
const kebab = (s) => s.replace(/([a-z0-9])([A-Z])/g, '$1-$2').replace(/_/g, '-').toLowerCase();

// ───────────────────────── config & storage ─────────────────────────

function configDir() {
  return (
    process.env.OCTOLENS_HOME ||
    path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'octolens')
  );
}
function readJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}
function writeJson(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}
const authFile = () => path.join(configDir(), 'auth.json');
const getAuth = (server) => readJson(authFile(), {})[server];
function setAuth(server, value) {
  const all = readJson(authFile(), {});
  if (value) all[server] = value;
  else delete all[server];
  writeJson(authFile(), all);
}
const toolsFile = (server) =>
  path.join(configDir(), `tools-${crypto.createHash('sha1').update(server).digest('hex').slice(0, 10)}.json`);

// ───────────────────────── http helpers ─────────────────────────

async function http_(url, opts = {}, timeoutMs = 30000) {
  try {
    return await fetch(url, { ...opts, signal: AbortSignal.timeout(timeoutMs) });
  } catch (e) {
    const why = e.name === 'TimeoutError' ? `timed out after ${timeoutMs / 1000}s` : e.cause?.code || e.message;
    throw new CliError(`Network error contacting ${url}: ${why}`, EXIT.NETWORK);
  }
}
async function optionalJson(url) {
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(15000) });
    return r.ok ? await r.json() : null;
  } catch {
    return null;
  }
}
async function drain(res) {
  try {
    await res.body?.cancel();
  } catch {}
}
const form = (obj) => new URLSearchParams(Object.entries(obj).filter(([, v]) => v != null));

// ───────────────────────── OAuth ─────────────────────────

async function discoverOAuth(server) {
  const u = new URL(server);
  let rmUrl;
  try {
    const r = await http_(server, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 0,
        method: 'initialize',
        params: { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: CLIENT_NAME, version: VERSION } },
      }),
    });
    rmUrl = /resource_metadata="([^"]+)"/.exec(r.headers.get('www-authenticate') || '')?.[1];
    await drain(r);
  } catch (e) {
    if (e instanceof CliError && e.code === EXIT.NETWORK) throw e;
  }
  const pathPart = u.pathname === '/' ? '' : u.pathname;
  let prm = null;
  for (const c of [rmUrl, `${u.origin}/.well-known/oauth-protected-resource${pathPart}`, `${u.origin}/.well-known/oauth-protected-resource`]) {
    if (!c) continue;
    prm = await optionalJson(c);
    if (prm) break;
  }
  const asUrl = prm?.authorization_servers?.[0] || u.origin;
  const a = new URL(asUrl);
  const ap = a.pathname === '/' ? '' : a.pathname.replace(/\/$/, '');
  let meta = null;
  for (const c of [
    `${a.origin}/.well-known/oauth-authorization-server${ap}`,
    `${a.origin}/.well-known/openid-configuration${ap}`,
    `${asUrl.replace(/\/$/, '')}/.well-known/openid-configuration`,
  ]) {
    meta = await optionalJson(c);
    if (meta) break;
  }
  if (!meta) throw new CliError(`Could not discover OAuth metadata for ${server}`, EXIT.AUTH);
  return { resource: prm?.resource || server, resourceScopes: prm?.scopes_supported, meta };
}

function pickScope(disc) {
  if (process.env.OCTOLENS_SCOPE) return process.env.OCTOLENS_SCOPE;
  const supported = disc.meta.scopes_supported || [];
  const scopes = new Set(disc.resourceScopes?.length ? disc.resourceScopes : supported.filter((s) => ['openid', 'profile', 'email'].includes(s)));
  if (supported.includes('offline_access')) scopes.add('offline_access');
  return [...scopes].join(' ');
}

async function registerClient(disc, redirectUri, scope) {
  if (process.env.OCTOLENS_CLIENT_ID) return process.env.OCTOLENS_CLIENT_ID;
  const ep = disc.meta.registration_endpoint;
  if (!ep) throw new CliError('Server does not support dynamic client registration.', EXIT.AUTH, 'Set OCTOLENS_CLIENT_ID to a pre-registered public client id.');
  const r = await http_(ep, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client_name: CLIENT_NAME,
      redirect_uris: [redirectUri],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      scope,
    }),
  });
  const body = await r.text();
  if (!r.ok) throw new CliError(`Client registration failed (${r.status}): ${body.slice(0, 300)}`, EXIT.AUTH);
  return JSON.parse(body).client_id;
}

function saveTokens(server, base, tok) {
  setAuth(server, {
    ...base,
    access_token: tok.access_token,
    refresh_token: tok.refresh_token ?? base.refresh_token,
    expires_at: tok.expires_in ? Date.now() + Number(tok.expires_in) * 1000 : undefined,
    scope: tok.scope ?? base.scope,
    updated_at: new Date().toISOString(),
  });
}

async function refreshTokens(server) {
  const a = getAuth(server);
  if (!a?.refresh_token) return null;
  const r = await http_(a.token_endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({ grant_type: 'refresh_token', refresh_token: a.refresh_token, client_id: a.client_id, resource: a.resource }),
  });
  if (!r.ok) {
    await drain(r);
    return null;
  }
  const tok = await r.json();
  saveTokens(server, a, tok);
  return tok.access_token;
}

async function getToken(server) {
  if (process.env.OCTOLENS_TOKEN) return process.env.OCTOLENS_TOKEN;
  const a = getAuth(server);
  if (!a?.access_token) return null;
  if (a.expires_at && a.expires_at - 60_000 < Date.now()) {
    const t = await refreshTokens(server);
    if (t) return t;
    return null;
  }
  return a.access_token;
}

function openBrowser(url) {
  const [cmd, args] =
    process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]] : ['xdg-open', [url]];
  try {
    const c = spawn(cmd, args, { stdio: 'ignore', detached: true });
    c.on('error', () => {});
    c.unref();
  } catch {}
}

async function loginAuthCode(server, disc, { noBrowser, paste, timeoutMs }) {
  const state = crypto.randomBytes(16).toString('base64url');
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');

  let resolveCb, rejectCb;
  const cb = new Promise((res, rej) => ((resolveCb = res), (rejectCb = rej)));
  // Validates an OAuth redirect (from the loopback listener or a pasted URL). Returns true if it carried a valid code.
  const accept = (u) => {
    const e = u.searchParams.get('error');
    const ok = !e && u.searchParams.get('state') === state && !!u.searchParams.get('code');
    if (e) rejectCb(new CliError(`Authorization failed: ${e} ${u.searchParams.get('error_description') || ''}`.trim(), EXIT.AUTH));
    else if (!ok) rejectCb(new CliError('Authorization redirect had a missing code or mismatched state.', EXIT.AUTH));
    else resolveCb(u.searchParams.get('code'));
    return ok;
  };
  const handler = (req, res) => {
    const u = new URL(req.url, 'http://localhost');
    if (u.pathname !== '/callback') {
      res.writeHead(404).end();
      return;
    }
    const ok = accept(u);
    res.writeHead(ok ? 200 : 400, { 'content-type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><meta charset=utf-8><title>Octolens CLI</title><body style="font:16px system-ui;padding:3rem"><h2>${ok ? 'Signed in' : 'Sign-in failed'}</h2><p>${ok ? 'You can close this tab and return to your terminal.' : 'Return to your terminal for details.'}</p>`);
  };
  // Clerk rewrites loopback redirect URIs to "localhost" at the consent step, so a client registered with
  // 127.0.0.1 is rejected ("redirect_uri does not match"). Register and use "localhost", and listen on
  // both loopback addresses since "localhost" may resolve to either.
  const srv = http.createServer(handler);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const srv6 = http.createServer(handler);
  const hasV6 = await new Promise((r) => {
    srv6.once('error', () => r(false));
    srv6.listen(port, '::1', () => r(true));
  });
  const redirectUri = `http://localhost:${port}/callback`;
  const timer = setTimeout(() => rejectCb(new CliError('Timed out waiting for browser sign-in.', EXIT.AUTH, 'Re-run `octolens login` (add --paste if the browser is on a different machine).')), timeoutMs);
  let rl;

  try {
    const scope = pickScope(disc);
    const clientId = await registerClient(disc, redirectUri, scope);
    const au = new URL(disc.meta.authorization_endpoint);
    for (const [k, v] of Object.entries({ response_type: 'code', client_id: clientId, redirect_uri: redirectUri, code_challenge: challenge, code_challenge_method: 'S256', state, scope, resource: disc.resource })) {
      if (v) au.searchParams.set(k, v);
    }
    err(`Open this URL to sign in to Octolens:\n\n  ${au}\n`);
    if (!noBrowser) openBrowser(au.toString());
    if (paste) {
      err('Browser on another machine? After approving, your browser will be sent to a http://localhost:… URL that fails to load.\nCopy that full URL from the address bar and paste it here, then press Enter:');
      rl = (await import('node:readline')).createInterface({ input: process.stdin });
      rl.once('line', (line) => {
        try {
          accept(new URL(line.trim()));
        } catch {
          rejectCb(new CliError('That does not look like a URL. Re-run `octolens login --paste` and paste the full redirect URL.', EXIT.USAGE));
        }
      });
    } else err('Waiting for you to finish signing in in the browser…');
    const code = await cb;
    const r = await http_(disc.meta.token_endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: form({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, client_id: clientId, code_verifier: verifier, resource: disc.resource }),
    });
    const text = await r.text();
    if (!r.ok) throw new CliError(`Token exchange failed (${r.status}): ${text.slice(0, 300)}`, EXIT.AUTH);
    return { clientId, tok: JSON.parse(text) };
  } finally {
    clearTimeout(timer);
    rl?.close();
    srv.close();
    srv.closeAllConnections?.();
    if (hasV6) {
      srv6.close();
      srv6.closeAllConnections?.();
    }
  }
}

// ───────────────────────── MCP client (streamable HTTP) ─────────────────────────

class McpClient {
  constructor(server, timeoutMs = 120000) {
    this.server = server;
    this.timeoutMs = timeoutMs;
    this.sessionId = null;
    this.protocol = null;
    this.initialized = false;
    this.nextId = 1;
    this.token = undefined;
    this.info = null;
  }

  async post(payload, { retryAuth = true, retrySession = true } = {}) {
    if (this.token === undefined) this.token = await getToken(this.server);
    const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'user-agent': `${CLIENT_NAME}/${VERSION}` };
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    if (this.sessionId) headers['mcp-session-id'] = this.sessionId;
    if (this.protocol) headers['mcp-protocol-version'] = this.protocol;
    const res = await http_(this.server, { method: 'POST', headers, body: JSON.stringify(payload) }, this.timeoutMs);

    if (res.status === 401) {
      await drain(res);
      if (retryAuth && !process.env.OCTOLENS_TOKEN) {
        const t = await refreshTokens(this.server);
        if (t) {
          this.token = t;
          return this.post(payload, { retryAuth: false, retrySession });
        }
      }
      throw new CliError('Not authenticated with Octolens.', EXIT.AUTH, 'Ask the user to run: octolens login');
    }
    if (res.status === 404 && this.sessionId && retrySession && payload.method !== 'initialize') {
      await drain(res);
      this.sessionId = null;
      this.initialized = false;
      await this.init();
      return this.post(payload, { retryAuth, retrySession: false });
    }
    if (!res.ok) {
      const body = (await res.text().catch(() => '')).slice(0, 400);
      throw new CliError(`Octolens server returned HTTP ${res.status}${body ? `: ${body}` : ''}`, res.status === 403 ? EXIT.AUTH : EXIT.NETWORK);
    }
    if (payload.id === undefined) {
      await drain(res);
      return { res, msg: null };
    }
    const ct = res.headers.get('content-type') || '';
    if (ct.includes('text/event-stream')) return { res, msg: await readSse(res, payload.id) };
    return { res, msg: await res.json() };
  }

  async init() {
    if (this.initialized) return;
    const { res, msg } = await this.post({
      jsonrpc: '2.0',
      id: this.nextId++,
      method: 'initialize',
      params: { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: CLIENT_NAME, version: VERSION } },
    });
    if (msg.error) throw new CliError(`initialize failed: ${msg.error.message}`, EXIT.NETWORK);
    this.sessionId = res.headers.get('mcp-session-id') || null;
    this.protocol = msg.result?.protocolVersion || PROTOCOL;
    this.info = msg.result?.serverInfo || null;
    this.initialized = true;
    await this.post({ jsonrpc: '2.0', method: 'notifications/initialized' });
  }

  async rpc(method, params) {
    await this.init();
    const { msg } = await this.post({ jsonrpc: '2.0', id: this.nextId++, method, params });
    if (msg.error) throw new CliError(`MCP error ${msg.error.code}: ${msg.error.message}`, EXIT.TOOL);
    return msg.result;
  }

  async listTools() {
    const tools = [];
    let cursor;
    do {
      const r = await this.rpc('tools/list', cursor ? { cursor } : {});
      tools.push(...(r.tools || []));
      cursor = r.nextCursor;
    } while (cursor);
    return tools;
  }

  callTool(name, args) {
    return this.rpc('tools/call', { name, arguments: args });
  }
}

async function readSse(res, id) {
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (value) buf += dec.decode(value, { stream: true });
    let m;
    while ((m = /\r?\n\r?\n/.exec(buf))) {
      const evt = buf.slice(0, m.index);
      buf = buf.slice(m.index + m[0].length);
      const data = evt
        .split(/\r?\n/)
        .filter((l) => l.startsWith('data:'))
        .map((l) => l.slice(5).replace(/^ /, ''))
        .join('\n');
      if (!data) continue;
      try {
        const msg = JSON.parse(data);
        if (msg.id === id && ('result' in msg || 'error' in msg)) {
          reader.cancel().catch(() => {});
          return msg;
        }
      } catch {}
    }
    if (done) break;
  }
  throw new CliError('Server closed the stream without a response.', EXIT.NETWORK);
}

// ───────────────────────── tools cache & schema → flags ─────────────────────────

async function getTools(client, { refresh = false } = {}) {
  const file = toolsFile(client.server);
  if (!refresh) {
    const c = readJson(file, null);
    if (c && Date.now() - c.fetched_at < TOOLS_TTL_MS) return { tools: c.tools, fromCache: true };
  }
  const tools = await client.listTools();
  try {
    writeJson(file, { fetched_at: Date.now(), tools });
  } catch {}
  return { tools, fromCache: false };
}

function levenshtein(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
}
const suggest = (word, options, n = 3) =>
  [...options].map((o) => [o, levenshtein(norm(word), norm(o))]).sort((x, y) => x[1] - y[1]).slice(0, n).filter(([, d]) => d <= Math.max(3, word.length / 2)).map(([o]) => o);

function findTool(tools, name) {
  return tools.find((t) => t.name === name) || tools.find((t) => norm(t.name) === norm(name));
}

// Non-null alternatives of a union schema (anyOf/oneOf), or null if the schema is not a union.
function unionAlts(schema = {}) {
  const a = schema.anyOf || schema.oneOf;
  return a && !schema.type ? a.filter((x) => x.type !== 'null') : null;
}
// A single representative schema for help text and flag typing. For unions that include an array
// (e.g. integer | integer[]), the array wins so the flag is documented as repeatable.
function effective(schema = {}) {
  const alts = unionAlts(schema);
  if (alts) {
    const pick = alts.find((x) => typeOf(x) === 'array') || alts.find((x) => x.type) || alts[0] || {};
    return { ...schema, ...pick, anyOf: undefined, oneOf: undefined };
  }
  return schema;
}
function typeOf(schema) {
  const s = effective(schema);
  return Array.isArray(s.type) ? s.type.find((t) => t !== 'null') : s.type;
}

function coerceScalar(schema, raw, flag) {
  const s = effective(schema);
  const t = typeOf(s);
  let v;
  if (t === 'integer' || t === 'number') {
    if (raw === true || raw === '' || Number.isNaN(Number(raw))) throw new CliError(`--${flag} expects a number, got "${raw}"`, EXIT.USAGE);
    v = Number(raw);
    if (t === 'integer' && !Number.isInteger(v)) throw new CliError(`--${flag} expects an integer, got "${raw}"`, EXIT.USAGE);
  } else if (t === 'boolean') {
    if (raw === true || raw === 'true') v = true;
    else if (raw === false || raw === 'false') v = false;
    else throw new CliError(`--${flag} expects true or false, got "${raw}"`, EXIT.USAGE);
  } else if (t === 'object' || t === 'array') {
    if (typeof raw !== 'string') throw new CliError(`--${flag} expects JSON`, EXIT.USAGE);
    try {
      v = JSON.parse(raw);
    } catch {
      throw new CliError(`--${flag} expects valid JSON, got: ${raw}`, EXIT.USAGE);
    }
  } else if (t === 'string') {
    if (raw === true) throw new CliError(`--${flag} requires a value`, EXIT.USAGE);
    v = String(raw);
  } else {
    // unknown type: keep strings, but accept JSON objects/arrays
    v = raw === true ? true : String(raw);
    if (typeof v === 'string' && /^[\[{]/.test(v.trim())) {
      try {
        v = JSON.parse(v);
      } catch {}
    }
  }
  if (s.enum && !s.enum.includes(v)) throw new CliError(`--${flag} must be one of: ${s.enum.join(', ')} (got "${v}")`, EXIT.USAGE);
  return v;
}

function coerce(schema, vals, flag) {
  const alts = unionAlts(schema);
  if (alts) {
    // Several flags or a JSON array means the array form; otherwise try each alternative in order.
    const wantsArray = vals.length > 1 || (typeof vals[0] === 'string' && vals[0].trim().startsWith('['));
    const ordered = wantsArray ? [...alts.filter((a) => typeOf(a) === 'array'), ...alts.filter((a) => typeOf(a) !== 'array')] : alts.filter((a) => typeOf(a) !== 'array').concat(alts.filter((a) => typeOf(a) === 'array'));
    let first;
    for (const a of ordered) {
      try {
        return coerce(a, vals, flag);
      } catch (e) {
        first ??= e;
      }
    }
    throw first;
  }
  const s = schema;
  if (typeOf(s) === 'array') {
    if (vals.length === 1 && typeof vals[0] === 'string' && vals[0].trim().startsWith('[')) {
      try {
        return JSON.parse(vals[0]);
      } catch {
        throw new CliError(`--${flag} expects a JSON array or repeated flags`, EXIT.USAGE);
      }
    }
    return vals.map((v) => coerceScalar(s.items || {}, v, flag));
  }
  return coerceScalar(s, vals[vals.length - 1], flag);
}

function readJsonArg(v) {
  const text = v === '-' ? fs.readFileSync(0, 'utf8') : String(v).startsWith('@') ? fs.readFileSync(String(v).slice(1), 'utf8') : String(v);
  try {
    const o = JSON.parse(text);
    if (!o || typeof o !== 'object' || Array.isArray(o)) throw new Error('not an object');
    return o;
  } catch (e) {
    throw new CliError(`--json must be a JSON object (inline, @file, or - for stdin): ${e.message}`, EXIT.USAGE);
  }
}

function toolSchemaInfo(tool) {
  const schema = tool.inputSchema || {};
  const props = schema.properties || {};
  const map = new Map(Object.keys(props).map((p) => [norm(p), p]));
  return { schema, props, map, required: new Set(schema.required || []) };
}

function buildArgs(tool, flags, jsonArg) {
  const { schema, props, map, required } = toolSchemaInfo(tool);
  const args = jsonArg ? readJsonArg(jsonArg) : {};
  const unknown = [];
  for (const [flag, vals] of Object.entries(flags)) {
    const prop = map.get(norm(flag));
    if (prop) args[prop] = coerce(props[prop], vals, flag);
    else if (!Object.keys(props).length && schema.additionalProperties !== false) args[flag] = vals.length > 1 ? vals : vals[0];
    else unknown.push(flag);
  }
  if (unknown.length) {
    const hints = unknown.map((u) => {
      const s = suggest(u, Object.keys(props), 1);
      return `--${u}${s.length ? ` (did you mean --${kebab(s[0])}?)` : ''}`;
    });
    throw new CliError(`Unknown option for ${tool.name}: ${hints.join(', ')}`, EXIT.USAGE, `Run: octolens ${tool.name} --help`);
  }
  const missing = [...required].filter((r) => args[r] === undefined);
  if (missing.length) throw new CliError(`Missing required option(s) for ${tool.name}: ${missing.map((m) => '--' + kebab(m)).join(', ')}`, EXIT.USAGE, `Run: octolens ${tool.name} --help`);
  return args;
}

function toolHelp(tool) {
  const { props, required } = toolSchemaInfo(tool);
  const lines = [`${tool.name}`, '', tool.description ? tool.description.trim() : '(no description)', '', `Usage: octolens ${tool.name} [options]`, ''];
  const names = Object.keys(props);
  if (names.length) {
    lines.push('Options:');
    for (const p of names) {
      const s = effective(props[p]);
      const t = typeOf(s);
      let sig = `--${kebab(p)}`;
      if (t === 'boolean') sig += ' (flag; --no-' + kebab(p) + ' to disable)';
      else if (t === 'array') sig += ` <${typeOf(s.items || {}) || 'value'}> (repeatable or JSON array)`;
      else if (t === 'object') sig += ' <json>';
      else sig += ` <${t || 'value'}>`;
      const bits = [];
      if (required.has(p)) bits.push('required');
      if (s.enum) bits.push(`one of: ${s.enum.join(' | ')}`);
      if (s.default !== undefined) bits.push(`default: ${JSON.stringify(s.default)}`);
      lines.push(`  ${sig}${bits.length ? `  [${bits.join('; ')}]` : ''}`);
      if (s.description) lines.push(`      ${s.description.replace(/\s+/g, ' ').trim()}`);
    }
    lines.push('');
  } else lines.push('This tool takes no options.', '');
  lines.push('Also: --json <object|@file|->  pass all arguments as one JSON object', '      --raw                      print the full MCP result envelope', '      --pretty / --compact       force JSON formatting');
  return lines.join('\n');
}

// ───────────────────────── output ─────────────────────────

function emit(data, g) {
  if (typeof data === 'string') {
    process.stdout.write(data.endsWith('\n') ? data : data + '\n');
    return;
  }
  const pretty = g.pretty || (!g.compact && process.stdout.isTTY);
  process.stdout.write(JSON.stringify(data, null, pretty ? 2 : 0) + '\n');
}

// Turns an MCP tool result into the value printed on stdout. If a result is one JSON block plus plain-text
// blocks (e.g. a "treat this as untrusted data" notice), the JSON is returned so stdout stays machine-parseable,
// and the text blocks are pushed onto `notes` for the caller to print on stderr.
function resultData(result, notes = []) {
  if (result.structuredContent !== undefined) return result.structuredContent;
  const content = result.content || [];
  if (content.every((c) => c.type === 'text')) {
    const texts = content.map((c) => c.text);
    const parsed = texts.map((t) => {
      try {
        const v = JSON.parse(t);
        return v && typeof v === 'object' ? { v } : null;
      } catch {}
      // A short plain-text notice line(s) followed by a JSON document, all in one block.
      const m = /\n[{[]/.exec(t);
      if (m && m.index < 600) {
        try {
          const v = JSON.parse(t.slice(m.index + 1));
          if (v && typeof v === 'object') return { v, note: t.slice(0, m.index) };
        } catch {}
      }
      return null;
    });
    const jsonIdx = parsed.map((p, i) => (p ? i : -1)).filter((i) => i >= 0);
    if (jsonIdx.length === 1) {
      const p = parsed[jsonIdx[0]];
      if (p.note) notes.push(p.note);
      notes.push(...texts.filter((_, i) => i !== jsonIdx[0]));
      return p.v;
    }
    if (texts.length === 1) {
      try {
        return JSON.parse(texts[0]);
      } catch {}
    }
    return texts.join('\n');
  }
  return content.map((c) => (c.type === 'text' ? { type: 'text', text: c.text } : c.type === 'image' ? { type: 'image', mimeType: c.mimeType, bytes_base64: c.data?.length } : c));
}

// ───────────────────────── arg parsing ─────────────────────────

const GLOBAL_VALUE = new Set(['server', 'timeout', 'json']);
const GLOBAL_BOOL = new Set(['pretty', 'compact', 'raw', 'help', 'version', 'refresh']);

function scanGlobals(argv) {
  const g = {};
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      rest.push(...argv.slice(i));
      break;
    }
    if (a === '-h') {
      g.help = true;
      continue;
    }
    const m = /^--([^=]+)(?:=(.*))?$/.exec(a);
    if (m && GLOBAL_BOOL.has(m[1])) {
      g[m[1]] = m[2] === undefined ? true : m[2] !== 'false';
    } else if (m && GLOBAL_VALUE.has(m[1])) {
      if (m[2] !== undefined) g[m[1]] = m[2];
      else if (argv[i + 1] !== undefined) g[m[1]] = argv[++i];
      else throw new CliError(`--${m[1]} requires a value`, EXIT.USAGE);
    } else rest.push(a);
  }
  return { g, rest };
}

function parseFlags(argv, isBool) {
  const pos = [];
  const flags = {};
  const add = (k, v) => (flags[k] ||= []).push(v);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      pos.push(...argv.slice(i + 1));
      break;
    }
    if (a.startsWith('--') && a.length > 2) {
      let name = a.slice(2);
      const eq = name.indexOf('=');
      if (eq >= 0) {
        add(name.slice(0, eq), name.slice(eq + 1));
        continue;
      }
      if (name.startsWith('no-') && isBool(name.slice(3))) {
        add(name.slice(3), false);
        continue;
      }
      if (isBool(name)) {
        add(name, true);
        continue;
      }
      const next = argv[i + 1];
      if (next === undefined || (next.startsWith('--') && next.length > 2)) add(name, true);
      else {
        add(name, next);
        i++;
      }
    } else pos.push(a);
  }
  return { pos, flags };
}

// ───────────────────────── commands ─────────────────────────

const HELP = `octolens ${VERSION} — drive Octolens from the shell (no MCP connector needed)

Usage:
  octolens login [--no-browser] [--paste]    Sign in via browser (--paste: browser is on another machine)
  octolens status                            Show auth state and verify the connection
  octolens logout                            Forget stored credentials
  octolens tools [name] [--refresh] [--raw]  List tools, or show one tool's options
  octolens <tool> [--option value …]         Run a tool (e.g. octolens search_mentions --query "acme")
  octolens call <tool> --json '{…}'          Run a tool with a JSON arguments object
  octolens skill                             Print agent instructions (SKILL.md) to stdout
  octolens install-skill [--dir <path>]      Install the agent skill (default: ~/.claude/skills/octolens)

Global options:
  --server <url>     MCP server (default ${DEFAULT_SERVER}; env OCTOLENS_MCP_URL)
  --json <obj|@file|->  JSON arguments for a tool call
  --raw              Print the full MCP result instead of just its content
  --pretty|--compact Force JSON formatting (default: pretty on a TTY, compact when piped)
  --timeout <secs>   Request timeout (default 120)
  --refresh          Refetch the tool list instead of using the 1h cache

Output: tool results go to stdout (JSON when the tool returns JSON); diagnostics go to stderr.
Exit codes: 0 ok · 1 tool/server error · 2 not authenticated · 3 bad usage · 4 network/transport

Env: OCTOLENS_TOKEN (bearer token, skips stored login) · OCTOLENS_HOME (config dir) · OCTOLENS_MCP_URL`;

function skillText() {
  const p = fileURLToPath(new URL('../SKILL.md', import.meta.url));
  try {
    return fs.readFileSync(p, 'utf8');
  } catch {
    throw new CliError('SKILL.md not found next to the CLI.', EXIT.TOOL);
  }
}

async function cmdLogin(server, argv, g) {
  const { flags } = parseFlags(argv, (n) => n === 'paste' || n === 'no-browser');
  const timeoutMs = (g.timeout ? Number(g.timeout) : 300) * 1000;
  const disc = await discoverOAuth(server);
  const { clientId, tok } = await loginAuthCode(server, disc, { noBrowser: !!flags['no-browser'] || !!flags.paste, paste: !!flags.paste, timeoutMs });
  saveTokens(server, { client_id: clientId, token_endpoint: disc.meta.token_endpoint, revocation_endpoint: disc.meta.revocation_endpoint, resource: disc.resource }, tok);
  const result = { status: 'logged_in', server, refreshable: !!tok.refresh_token, expires_in: tok.expires_in ?? null };
  emit(result, g);
}

function decodeJwt(t) {
  try {
    const p = t.split('.');
    return p.length === 3 ? JSON.parse(Buffer.from(p[1], 'base64url').toString('utf8')) : null;
  } catch {
    return null;
  }
}

async function cmdStatus(server, g) {
  const a = getAuth(server);
  const out = { server, authenticated: false };
  if (process.env.OCTOLENS_TOKEN) out.credential = 'OCTOLENS_TOKEN env';
  else if (a?.access_token) {
    out.credential = 'stored login';
    out.refreshable = !!a.refresh_token;
    if (a.expires_at) out.access_token_expires_at = new Date(a.expires_at).toISOString();
    const claims = decodeJwt(a.access_token);
    if (claims) out.account = Object.fromEntries(['sub', 'email', 'name', 'org_id'].filter((k) => claims[k]).map((k) => [k, claims[k]]));
  } else {
    out.credential = 'none';
    out.hint = 'Run: octolens login';
    emit(out, g);
    process.exitCode = EXIT.AUTH;
    return;
  }
  try {
    const client = new McpClient(server, 30000);
    await client.init();
    out.authenticated = true;
    out.server_info = client.info;
  } catch (e) {
    if (!(e instanceof CliError)) throw e;
    out.error = e.message;
    if (e.hint) out.hint = e.hint;
    process.exitCode = e.code;
  }
  emit(out, g);
}

async function cmdLogout(server, g) {
  const a = getAuth(server);
  if (a?.revocation_endpoint && a.refresh_token) {
    try {
      await http_(a.revocation_endpoint, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form({ token: a.refresh_token, client_id: a.client_id }) }, 10000);
    } catch {}
  }
  setAuth(server, null);
  try {
    fs.rmSync(toolsFile(server), { force: true });
  } catch {}
  emit({ status: 'logged_out', server }, g);
}

async function cmdTools(client, rest, g) {
  const { tools } = await getTools(client, { refresh: !!g.refresh });
  if (rest[0]) {
    const t = findTool(tools, rest[0]);
    if (!t) throw unknownTool(rest[0], tools);
    if (g.raw) emit(t, g);
    else process.stdout.write(toolHelp(t) + '\n');
    return;
  }
  if (g.raw) return emit(tools, g);
  const w = Math.max(...tools.map((t) => t.name.length), 4);
  for (const t of tools) {
    const first = (t.description || '').split('\n').find((l) => l.trim()) || '';
    process.stdout.write(`${t.name.padEnd(w)}  ${first.trim().slice(0, 110)}\n`);
  }
  err(`\n${tools.length} tools. Details: octolens <tool> --help · Run: octolens <tool> --option value`);
}

function unknownTool(name, tools) {
  const s = suggest(name, tools.map((t) => t.name));
  return new CliError(`Unknown command or tool: ${name}`, EXIT.USAGE, s.length ? `Did you mean: ${s.join(', ')}?  (list all: octolens tools)` : 'List tools with: octolens tools');
}

async function cmdRunTool(client, name, argv, g) {
  let { tools, fromCache } = await getTools(client, { refresh: !!g.refresh });
  let tool = findTool(tools, name);
  if (!tool && fromCache) {
    ({ tools } = await getTools(client, { refresh: true }));
    tool = findTool(tools, name);
  }
  if (!tool) throw unknownTool(name, tools);

  const { map, props } = toolSchemaInfo(tool);
  const isBool = (n) => {
    const p = map.get(norm(n));
    return !!p && typeOf(props[p]) === 'boolean';
  };
  const { pos, flags } = parseFlags(argv, isBool);
  if (g.help || flags.help) {
    process.stdout.write(toolHelp(tool) + '\n');
    return;
  }
  if (pos.length) throw new CliError(`Unexpected argument "${pos[0]}". Tool options are passed as --name value.`, EXIT.USAGE, `Run: octolens ${tool.name} --help`);
  const args = buildArgs(tool, flags, g.json);
  const result = await client.callTool(tool.name, args);
  if (g.raw) emit(result, g);
  else if (result.isError) {
    const d = resultData(result);
    err(typeof d === 'string' ? d : JSON.stringify(d));
    process.exitCode = EXIT.TOOL;
    return;
  } else {
    const notes = [];
    const data = resultData(result, notes);
    for (const n of notes) err(`note: ${n.trim()}`);
    emit(data, g);
  }
  if (result.isError) process.exitCode = EXIT.TOOL;
}

function cmdInstallSkill(argv, g) {
  const { flags } = parseFlags(argv, (n) => n === 'force');
  const dir = flags.dir?.[0] ? path.resolve(String(flags.dir[0])) : path.join(os.homedir(), '.claude', 'skills', 'octolens');
  const file = path.join(dir, 'SKILL.md');
  if (fs.existsSync(file) && !flags.force) throw new CliError(`${file} already exists.`, EXIT.USAGE, 'Pass --force to overwrite.');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(file, skillText());
  emit({ status: 'installed', path: file }, g);
}

async function main(argv) {
  const { g, rest } = scanGlobals(argv);
  if (g.version) return void process.stdout.write(VERSION + '\n');
  const [cmd, ...cmdArgs] = rest;
  if (!cmd || cmd === 'help' || (g.help && !cmd)) return void process.stdout.write(HELP + '\n');

  const server = (g.server || process.env.OCTOLENS_MCP_URL || DEFAULT_SERVER).replace(/\/$/, '');
  const timeoutMs = g.timeout ? Number(g.timeout) * 1000 : 120000;
  if (!(timeoutMs > 0)) throw new CliError('--timeout must be a positive number of seconds', EXIT.USAGE);

  switch (cmd) {
    case 'login':
      return cmdLogin(server, cmdArgs, g);
    case 'logout':
      return cmdLogout(server, g);
    case 'status':
    case 'whoami':
      return cmdStatus(server, g);
    case 'skill':
      return void process.stdout.write(skillText());
    case 'install-skill':
      return cmdInstallSkill(cmdArgs, g);
    case 'tools':
    case 'list':
      return cmdTools(new McpClient(server, timeoutMs), cmdArgs, g);
    case 'call': {
      if (!cmdArgs[0] || cmdArgs[0].startsWith('--')) throw new CliError('Usage: octolens call <tool> [--option value …]', EXIT.USAGE);
      return cmdRunTool(new McpClient(server, timeoutMs), cmdArgs[0], cmdArgs.slice(1), g);
    }
    default:
      return cmdRunTool(new McpClient(server, timeoutMs), cmd, cmdArgs, g);
  }
}

main(process.argv.slice(2)).catch((e) => {
  if (e instanceof CliError) {
    err(`error: ${e.message}`);
    if (e.hint) err(e.hint);
    process.exitCode = e.code;
  } else {
    err(`unexpected error: ${e?.stack || e}`);
    process.exitCode = 1;
  }
});
