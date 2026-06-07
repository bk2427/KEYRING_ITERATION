// KEYRING dashboard + approval API + Slack approval callbacks.
require('./env').loadDotEnv();
const http = require('http');
const fs = require('fs');
const path = require('path');
const net = require('net');
const querystring = require('querystring');
const core = require('./core');
const ap = require('./approver');
const slack = require('./slack');
const policy = require('./policy');

const PORT = parseInt(process.env.PORT || process.env.KEYRING_SERVER_PORT || '3000', 10);
const PROXY_PORT = parseInt(process.env.KEYRING_PROXY_PORT || '8080', 10);
const MODE_TO_PROXY = { block: 'denied', ask: 'requires_approval', allow: 'allowed' };
const proxyToMode = p => (p === 'denied' ? 'block' : (p === 'allowed' ? 'allow' : 'ask'));

function dashboardUrl() { return core.getRuntimeConfig().dashboardUrl || process.env.KEYRING_DASHBOARD_URL || undefined; }
if (process.env.KEYRING_DASHBOARD_URL) core.setRuntimeConfig({ dashboardUrl: process.env.KEYRING_DASHBOARD_URL });

function probePort(port) {
  return new Promise(resolve => {
    const s = net.createConnection({ host: '127.0.0.1', port, timeout: 500 });
    s.on('connect', () => { s.destroy(); resolve(true); });
    s.on('error', () => { s.destroy(); resolve(false); });
    s.on('timeout', () => { s.destroy(); resolve(false); });
  });
}
function send(res, code, body, type) { res.writeHead(code, { 'content-type': type || 'application/json' }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); }
function sendText(res, code, text) { send(res, code, text + '\n', 'text/plain; charset=utf-8'); }
function readBody(req) { return new Promise(r => { let d = ''; req.on('data', c => d += c); req.on('end', () => r(d)); }); }
function escapeHtml(v) { return String(v == null ? '' : v).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]); }

function slackDecisionConfirmPage(params) {
  const safe = Object.fromEntries(Object.entries(params).map(([k, v]) => [k, escapeHtml(v)]));
  const label = params.decision === 'allow' ? 'Allow' : 'Deny';
  const hidden = ['decision', 'id', 'token'].filter(k => params[k]).map(k => `<input type="hidden" name="${k}" value="${safe[k]}">`).join('\n');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Confirm</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.45 -apple-system,sans-serif;background:#101418;color:#eef2f5}
button{border:0;border-radius:8px;padding:12px 18px;font-weight:700;cursor:pointer;background:${params.decision === 'allow' ? '#2f9e44' : '#e03131'};color:#fff}</style></head>
<body><form method="post" action="/api/slack/decision"><div style="text-align:center"><h1>${escapeHtml(label)} this request?</h1>${hidden}<button type="submit">${escapeHtml(label)}</button></div></form></body></html>`;
}
async function handleSlackDecision(params, res) {
  const { decision, id, token } = params;
  if (!id || !slack.verifyDecisionToken(id, decision, token)) return sendText(res, 403, 'KEYRING rejected this link: bad or expired signature.');
  const before = ap.getApproval(id);
  if (!before) return sendText(res, 404, 'KEYRING could not find that approval (stale link).');
  if (before.status !== 'pending') return sendText(res, 409, `KEYRING already ${before.status} this request by ${before.approver || 'unknown'}.`);
  const status = decision === 'allow' ? 'approved' : 'denied';
  const resolved = ap.resolve(id, status, 'slack-link');
  if (resolved && before.slack && slack.isEnabled()) slack.update(before.slack, resolved, status, 'slack-link', { cli: before.cli, dashboardUrl: dashboardUrl() }).catch(() => {});
  return sendText(res, 200, status === 'approved' ? 'Approved — you can close this tab.' : 'Denied — you can close this tab.');
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://localhost');
  const p = u.pathname;

  if (req.method === 'GET' && p === '/') return send(res, 200, fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.html'), 'utf8'), 'text/html');
  if (req.method === 'GET' && p === '/api/audit') return send(res, 200, core.getAudit(u.searchParams.get('taskId') || undefined));
  if (req.method === 'GET' && p === '/api/pending') return send(res, 200, ap.listPending(u.searchParams.get('taskId') || undefined));

  // proxy health (simple TCP probe — no helper)
  if (req.method === 'GET' && p === '/api/proxy/health') return send(res, 200, { listening: await probePort(PROXY_PORT), port: PROXY_PORT });

  // --- guarded CLIs ---
  if (req.method === 'GET' && p === '/api/clis') {
    const rules = core.listAccessRules();
    const have = new Set(rules.map(r => r.cli));
    return send(res, 200, {
      protected: rules.map(r => ({ cli: r.cli, mode: proxyToMode(r.proxy), hosts: core.hostsForCli(r.cli) })),
      suggestions: core.knownClis().filter(n => !have.has(n)).map(n => ({ cli: n, hosts: core.hostsForCli(n) }))
    });
  }
  if (req.method === 'POST' && p === '/api/clis') {
    const body = JSON.parse((await readBody(req)) || '{}');
    const name = String(body.name || '').trim();
    if (!name) return send(res, 400, { error: 'name_required' });
    return send(res, 200, { cli: name, mode: proxyToMode(core.ensureAccessRule(name).proxy) });
  }
  if (req.method === 'POST' && p.match(/^\/api\/clis\/[^/]+\/mode$/)) {
    const name = decodeURIComponent(p.split('/')[3]);
    const body = JSON.parse((await readBody(req)) || '{}');
    const proxy = MODE_TO_PROXY[body.mode];
    if (!proxy) return send(res, 400, { error: 'invalid_mode', options: Object.keys(MODE_TO_PROXY) });
    if (proxy === 'allowed') core.grantProxyAccess(name, { by: 'dashboard' });
    else if (proxy === 'denied') core.denyProxyGrant(name, { by: 'dashboard' });
    else core.requireProxyApproval(name, { by: 'dashboard' });
    return send(res, 200, { cli: name, mode: body.mode });
  }
  if (req.method === 'DELETE' && p.match(/^\/api\/clis\/[^/]+$/)) {
    const name = decodeURIComponent(p.split('/')[3]);
    return send(res, 200, { cli: name, removed: !!core.removeAccessRule(name) });
  }

  // --- your agents ---
  if (req.method === 'GET' && p === '/api/agents') {
    return send(res, 200, {
      agents: core.listAgents().map(a => {
        const t = core.getTrust(a.agentId);
        const behavior = (core.getBehavior(a.agentId) || []).reduce((m, e) => { m[e.event] = (m[e.event] || 0) + 1; return m; }, {});
        return { ...a, trust: t ? { tier: t.tier, risk: t.risk, route: t.route, action: t.action, score: t.score } : null, behavior, runCommand: `keyring run --agent ${a.agentId} -- <your agent command>` };
      })
    });
  }
  if (req.method === 'POST' && p === '/api/agents') {
    const body = JSON.parse((await readBody(req)) || '{}');
    const agentId = String(body.agentId || body.id || '').trim();
    if (!agentId) return send(res, 400, { error: 'agentId_required' });
    return send(res, 200, core.addAgent(agentId, { name: body.name, command: body.command }));
  }
  if (req.method === 'DELETE' && p.match(/^\/api\/agents\/[^/]+$/)) {
    const agentId = decodeURIComponent(p.split('/')[3]);
    return send(res, 200, { agentId, removed: !!core.removeAgent(agentId) });
  }

  // --- trust + policy ---
  if (req.method === 'GET' && p === '/api/trust') {
    const agents = core.listTrust().map(t => {
      const behavior = (core.getBehavior(t.agentId) || []).reduce((m, e) => { m[e.event] = (m[e.event] || 0) + 1; return m; }, {});
      return { agentId: t.agentId, tier: t.tier, risk: t.risk, route: t.route, score: t.score, action: t.action, reason: t.reason, behavior };
    });
    return send(res, 200, { policy: policy.loadPolicy(), agents });
  }
  if (req.method === 'POST' && p === '/api/policy') {
    const body = JSON.parse((await readBody(req)) || '{}');
    if (body.reset) { core.setRuntimeConfig({ valironPolicy: {} }); return send(res, 200, policy.loadPolicy()); }
    if (!body.profile || !policy.PROFILES[body.profile]) return send(res, 400, { error: 'unknown_profile', options: Object.keys(policy.PROFILES) });
    core.setRuntimeConfig({ valironPolicy: { ...(core.getRuntimeConfig().valironPolicy || {}), profile: body.profile } });
    return send(res, 200, policy.loadPolicy());
  }

  // --- approvals (dashboard) ---
  if (req.method === 'POST' && (p === '/api/approve' || p === '/api/deny')) {
    const body = JSON.parse((await readBody(req)) || '{}');
    const status = p.endsWith('approve') ? 'approved' : 'denied';
    const before = ap.getApproval(body.id);
    const resolved = ap.resolve(body.id, status, body.approver || 'dashboard');
    if (resolved && before && before.slack && slack.isEnabled()) slack.update(before.slack, resolved, status, resolved.approver, { cli: before.cli, dashboardUrl: dashboardUrl() }).catch(() => {});
    return send(res, 200, resolved);
  }

  // --- Slack approval callbacks ---
  if (req.method === 'GET' && p === '/api/slack/decision') return send(res, 200, slackDecisionConfirmPage(Object.fromEntries(u.searchParams.entries())), 'text/html; charset=utf-8');
  if (req.method === 'POST' && p === '/api/slack/decision') {
    const raw = await readBody(req);
    const params = (req.headers['content-type'] || '').includes('application/json') ? JSON.parse(raw || '{}') : querystring.parse(raw);
    return handleSlackDecision(params, res);
  }
  if (req.method === 'POST' && p === '/api/slack/interactivity') {
    const raw = await readBody(req);
    if (!slack.verifySignature(raw, req.headers['x-slack-request-timestamp'], req.headers['x-slack-signature'])) return send(res, 401, { error: 'bad_signature' });
    const payload = JSON.parse(querystring.parse(raw).payload || '{}');
    const action = (payload.actions || [])[0] || {};
    const status = (action.action_id === 'allow') ? 'approved' : 'denied';
    const before = ap.getApproval(action.value);
    if (before && before.status !== 'pending') return send(res, 200, { text: `Already ${before.status} by ${before.approver}` });
    const who = '@' + ((payload.user && payload.user.username) || 'slack');
    const resolved = ap.resolve(action.value, status, who);
    const target = payload.response_url ? { responseUrl: payload.response_url } : (before && before.slack) || {};
    if (resolved && (target.responseUrl || target.channel)) slack.update(target, resolved, status, who, { cli: before && before.cli }).catch(() => {});
    return send(res, 200, '');
  }

  send(res, 404, { error: 'not_found' });
});
server.listen(PORT, () => process.stderr.write(`[KEYRING] dashboard + approval server on :${PORT}\n`));
