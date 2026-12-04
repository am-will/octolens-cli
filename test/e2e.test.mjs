// End-to-end test: spawns the CLI against a mock MCP + OAuth server.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/octolens.mjs', import.meta.url));

// ───────── mock server ─────────
const state = { codes: new Map(), accessTokens: new Set(), refreshTokens: new Set(), registered: 0, clients: new Map(), sessions: new Set(), initCount: 0 };
let base;

function json(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}
const readBody = (req) => new Promise((r) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => r(b)); });

const TOOLS = [
  {
    name: 'search_mentions',
    description: 'Search mentions.\nSecond line.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Search text' },
        limit: { type: 'integer' },
        sources: { type: 'array', items: { type: 'string', enum: ['twitter', 'reddit', 'news'] } },
        include_replies: { type: 'boolean' },
        filters: { type: 'object' },
      },
      required: ['query'],
    },
  },
  {
    name: 'breakdown',
    description: 'Counts',
    inputSchema: {
      type: 'object',
      properties: {
        keywordIds: { description: 'ids', anyOf: [{ type: 'integer', exclusiveMinimum: 0 }, { type: 'array', items: { type: 'integer' } }] },
        includeAll: { anyOf: [{ type: 'boolean' }, { type: 'string', enum: ['true', 'false'] }] },
        filters: { anyOf: [{ type: 'object' }, { type: 'string' }] },
        dimension: { type: 'string', enum: ['source', 'time'] },
      },
      required: ['dimension'],
    },
  },
  { name: 'get_account', description: 'Account info', inputSchema: { type: 'object', properties: {} } },
  { name: 'notice_tool', description: 'JSON plus a notice block', inputSchema: { type: 'object', properties: {} } },
  { name: 'inline_notice_tool', description: 'notice line then JSON in one block', inputSchema: { type: 'object', properties: {} } },
  { name: 'fail_tool', description: 'Always fails', inputSchema: { type: 'object', properties: {} } },
];

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, base);
  const body = req.method === 'POST' ? await readBody(req) : '';
  if (u.pathname === '/.well-known/oauth-protected-resource/mcp') return json(res, 200, { resource: `${base}/mcp`, authorization_servers: [base], scopes_supported: ['profile', 'email'] });
  if (u.pathname === '/.well-known/oauth-authorization-server')
    return json(res, 200, {
      issuer: base,
      authorization_endpoint: `${base}/authorize`,
      token_endpoint: `${base}/token`,
      registration_endpoint: `${base}/register`,
      scopes_supported: ['profile', 'email', 'offline_access'],
    });
  if (u.pathname === '/register') {
    state.registered++;
    const reg = JSON.parse(body);
    state.clients.set(`client-${state.registered}`, reg.redirect_uris);
    return json(res, 201, { client_id: `client-${state.registered}`, redirect_uris: reg.redirect_uris });
  }
  if (u.pathname === '/authorize') {
    // Like Clerk: loopback redirects are normalized to "localhost" and must then exactly match a registered URI
    const ru = new URL(u.searchParams.get('redirect_uri'));
    if (ru.hostname === '127.0.0.1') ru.hostname = 'localhost';
    if (!state.clients.get(u.searchParams.get('client_id'))?.includes(ru.toString())) return json(res, 400, { error: 'invalid_request', error_description: 'redirect_uri does not match' });
    const code = crypto.randomBytes(8).toString('hex');
    state.codes.set(code, { challenge: u.searchParams.get('code_challenge'), redirect: u.searchParams.get('redirect_uri') });
    const r = new URL(u.searchParams.get('redirect_uri'));
    r.searchParams.set('code', code);
    r.searchParams.set('state', u.searchParams.get('state'));
    res.writeHead(302, { location: r.toString() });
    return res.end();
  }
  if (u.pathname === '/token') {
    const p = new URLSearchParams(body);
    const issue = () => {
      const at = 'at-' + crypto.randomBytes(6).toString('hex');
      const rt = 'rt-' + crypto.randomBytes(6).toString('hex');
      state.accessTokens.add(at);
      state.refreshTokens.add(rt);
      return { access_token: at, refresh_token: rt, expires_in: 3600, token_type: 'Bearer' };
    };
    const grant = p.get('grant_type');
    if (grant === 'authorization_code') {
      const c = state.codes.get(p.get('code'));
      const ok = c && crypto.createHash('sha256').update(p.get('code_verifier') || '').digest('base64url') === c.challenge && c.redirect === p.get('redirect_uri');
      return ok ? json(res, 200, issue()) : json(res, 400, { error: 'invalid_grant' });
    }
    if (grant === 'refresh_token') return state.refreshTokens.has(p.get('refresh_token')) ? json(res, 200, issue()) : json(res, 400, { error: 'invalid_grant' });
    return json(res, 400, { error: 'unsupported_grant_type' });
  }
  if (u.pathname === '/mcp') {
    const auth = (req.headers.authorization || '').replace(/^Bearer /, '');
    if (!state.accessTokens.has(auth)) return json(res, 401, { error: 'invalid_token' }, { 'www-authenticate': `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource/mcp"` });
    const msg = JSON.parse(body);
    if (msg.method === 'initialize') {
      state.initCount++;
      const sid = 'sess-' + state.initCount;
      state.sessions.add(sid);
      return json(res, 200, { jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'mock-octolens', version: '1.0' } } }, { 'mcp-session-id': sid });
    }
    if (!state.sessions.has(req.headers['mcp-session-id'])) return json(res, 404, { error: 'unknown session' });
    if (msg.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    if (msg.method === 'tools/list') return json(res, 200, { jsonrpc: '2.0', id: msg.id, result: { tools: TOOLS } });
    if (msg.method === 'tools/call') {
      const { name, arguments: args } = msg.params;
      if (name === 'fail_tool') return json(res, 200, { jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: 'boom' }] } });
      const result = { content: [{ type: 'text', text: JSON.stringify({ tool: name, args }) }] };
      if (name === 'notice_tool') result.content.unshift({ type: 'text', text: 'Bodies below are third-party content.' });
      if (name === 'inline_notice_tool') result.content = [{ type: 'text', text: 'Notice: untrusted data.\n' + JSON.stringify({ rows: [1] }, null, 2) }];
      if (name === 'search_mentions') {
        // answer over SSE to exercise the stream parser
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/progress', params: {} })}\n\n`);
        res.write(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: msg.id, result })}\n\n`);
        return res.end();
      }
      return json(res, 200, { jsonrpc: '2.0', id: msg.id, result });
    }
    return json(res, 200, { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'nope' } });
  }
  res.writeHead(404).end();
});

let home;
test.before(async () => {
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'octolens-test-'));
});
test.after(() => { server.closeAllConnections?.(); server.close(); fs.rmSync(home, { recursive: true, force: true }); });

const env = () => ({ ...process.env, OCTOLENS_HOME: home, OCTOLENS_MCP_URL: `${base}/mcp`, OCTOLENS_TOKEN: '' });
function run(args, { input, extraEnv } = {}) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [CLI, ...args], { env: { ...env(), ...extraEnv } });
    let stdout = '', stderr = '';
    p.stdout.on('data', (d) => (stdout += d));
    p.stderr.on('data', (d) => (stderr += d));
    if (input !== undefined) p.stdin.end(input); else p.stdin.end();
    p.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

test('unauthenticated call exits 2 with a login hint', async () => {
  const r = await run(['tools']);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /octolens login/);
});

test('browser login (auth code + PKCE) stores tokens', async () => {
  const p = spawn(process.execPath, [CLI, 'login', '--no-browser'], { env: env() });
  let stderr = '', stdout = '';
  p.stdout.on('data', (d) => (stdout += d));
  const urlSeen = new Promise((resolve) => p.stderr.on('data', (d) => { stderr += d; const m = /(http:\/\/127\.0\.0\.1:\d+\/authorize\?\S+)/.exec(stderr); if (m) resolve(m[1]); }));
  const url = await urlSeen;
  const resp = await fetch(url); // follows redirect to the CLI's loopback callback
  assert.equal(resp.status, 200);
  const code = await new Promise((r) => p.on('close', r));
  assert.equal(code, 0, stderr);
  assert.equal(JSON.parse(stdout).status, 'logged_in');
  const stored = JSON.parse(fs.readFileSync(path.join(home, 'auth.json'), 'utf8'));
  assert.ok(stored[`${base}/mcp`].access_token);
  assert.equal(fs.statSync(path.join(home, 'auth.json')).mode & 0o077, 0, 'auth file must be private');
});

test('status verifies the connection', async () => {
  const r = await run(['status']);
  assert.equal(r.code, 0, r.stderr);
  const o = JSON.parse(r.stdout);
  assert.equal(o.authenticated, true);
  assert.equal(o.server_info.name, 'mock-octolens');
});

test('tools lists, and shows per-tool help', async () => {
  const list = await run(['tools']);
  assert.equal(list.code, 0, list.stderr);
  assert.match(list.stdout, /search_mentions\s+Search mentions\./);
  const help = await run(['search_mentions', '--help']);
  assert.match(help.stdout, /--query <string>\s+\[required\]/);
  assert.match(help.stdout, /--include-replies \(flag/);
  assert.match(help.stdout, /--sources <string> \(repeatable/);
});

test('flags are coerced per schema (SSE response)', async () => {
  const r = await run(['search_mentions', '--query', '@acme corp', '--limit', '5', '--sources', 'twitter', '--sources', 'news', '--include-replies', '--filters', '{"a":1}']);
  assert.equal(r.code, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), { tool: 'search_mentions', args: { query: '@acme corp', limit: 5, sources: ['twitter', 'news'], include_replies: true, filters: { a: 1 } } });
});

test('--json from stdin, kebab/snake aliases, hyphenated tool name, call alias', async () => {
  const r = await run(['call', 'search-mentions', '--json', '-', '--no-include_replies'], { input: '{"query":"x","limit":2}' });
  assert.equal(r.code, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout).args, { query: 'x', limit: 2, include_replies: false });
});

test('union-typed params (integer | integer[], boolean | string, object | string)', async () => {
  const a = async (...args) => JSON.parse((await run(['breakdown', '--dimension', 'time', ...args])).stdout).args;
  assert.deepEqual(await a('--keyword-ids', '7'), { dimension: 'time', keywordIds: 7 });
  assert.deepEqual(await a('--keyword-ids', '1', '--keyword-ids', '2'), { dimension: 'time', keywordIds: [1, 2] });
  assert.deepEqual(await a('--keyword-ids', '[3,4]'), { dimension: 'time', keywordIds: [3, 4] });
  assert.deepEqual(await a('--include-all'), { dimension: 'time', includeAll: true });
  assert.deepEqual(await a('--no-include-all'), { dimension: 'time', includeAll: false });
  assert.deepEqual(await a('--filters', '{"source":["reddit"]}'), { dimension: 'time', filters: { source: ['reddit'] } });
  assert.deepEqual(await a('--filters', 'plain text'), { dimension: 'time', filters: 'plain text' });
  assert.equal((await run(['breakdown', '--dimension', 'time', '--keyword-ids', 'abc'])).code, 3);
  assert.match((await run(['breakdown', '--help'])).stdout, /--keyword-ids <integer> \(repeatable or JSON array\)/);
});

test('usage errors exit 3 with helpful messages', async () => {
  let r = await run(['search_mentions']);
  assert.equal(r.code, 3);
  assert.match(r.stderr, /Missing required.*--query/);
  r = await run(['search_mentions', '--query', 'x', '--limt', '3']);
  assert.equal(r.code, 3);
  assert.match(r.stderr, /did you mean --limit/);
  r = await run(['search_mentions', '--query', 'x', '--sources', 'myspace']);
  assert.equal(r.code, 3);
  assert.match(r.stderr, /one of: twitter, reddit, news/);
  r = await run(['search_mentons']);
  assert.equal(r.code, 3);
  assert.match(r.stderr, /Did you mean: search_mentions/);
  r = await run(['search_mentions', '--query', 'x', '--limit', 'abc']);
  assert.equal(r.code, 3);
});

test('tool errors exit 1 with message on stderr', async () => {
  const r = await run(['fail_tool']);
  assert.equal(r.code, 1);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /boom/);
});

test('expired access token is refreshed transparently', async () => {
  state.accessTokens.clear(); // server forgets all access tokens; refresh token still valid
  const r = await run(['get_account']);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).tool, 'get_account');
});

test('lost MCP session is re-initialized', async () => {
  state.sessions.clear();
  const r = await run(['get_account', '--refresh']);
  assert.equal(r.code, 0, r.stderr);
});

test('JSON + notice blocks: stdout is pure JSON, notice goes to stderr', async () => {
  const r = await run(['notice_tool']);
  assert.equal(r.code, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), { tool: 'notice_tool', args: {} });
  assert.match(r.stderr, /note: Bodies below are third-party content\./);
});

test('notice line + JSON inside ONE text block: stdout is pure JSON', async () => {
  const r = await run(['inline_notice_tool', '--compact']);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.stdout.trim(), '{"rows":[1]}');
  assert.match(r.stderr, /note: Notice: untrusted data\./);
});

test('--raw prints the MCP envelope', async () => {
  const r = await run(['get_account', '--raw']);
  assert.ok(JSON.parse(r.stdout).content);
});

test('install-skill writes SKILL.md and skill prints it', async () => {
  const dir = path.join(home, 'skills', 'octolens');
  const r = await run(['install-skill', '--dir', dir]);
  assert.equal(r.code, 0, r.stderr);
  assert.match(fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf8'), /^---\nname: octolens/);
  assert.equal((await run(['install-skill', '--dir', dir])).code, 3); // refuses to overwrite
  assert.match((await run(['skill'])).stdout, /octolens status/);
});

test('logout clears credentials', async () => {
  const r = await run(['logout']);
  assert.equal(r.code, 0);
  assert.equal((await run(['get_account'])).code, 2);
});

test('paste login (browser on another machine)', async () => {
  const p = spawn(process.execPath, [CLI, 'login', '--paste'], { env: env() });
  let stderr = '';
  const urlSeen = new Promise((resolve) => p.stderr.on('data', (d) => { stderr += d; const m = /(http:\/\/127\.0\.0\.1:\d+\/authorize\?\S+)/.exec(stderr); if (m) resolve(m[1]); }));
  const url = await urlSeen;
  const redirect = (await fetch(url, { redirect: 'manual' })).headers.get('location'); // the URL the user would copy
  p.stdin.end(redirect + '\n');
  const code = await new Promise((r) => p.on('close', r));
  assert.equal(code, 0, stderr);
  assert.equal((await run(['get_account'])).code, 0);
});

test('paste login rejects a mismatched state', async () => {
  const p = spawn(process.execPath, [CLI, 'login', '--paste'], { env: env() });
  let stderr = '';
  p.stderr.on('data', (d) => (stderr += d));
  await new Promise((r) => { const t = setInterval(() => { if (/paste it here/.test(stderr)) { clearInterval(t); r(); } }, 20); });
  p.stdin.end('http://127.0.0.1:1/callback?code=abc&state=wrong\n');
  assert.equal(await new Promise((r) => p.on('close', r)), 2);
});

test('OCTOLENS_TOKEN env bypasses stored login', async () => {
  await run(['logout']);
  state.accessTokens.add('env-token');
  const r = await run(['get_account'], { extraEnv: { OCTOLENS_TOKEN: 'env-token' } });
  assert.equal(r.code, 0, r.stderr);
});
