// KEYRING egress proxy — the enforcement point.
//
// An agent's web traffic is pointed here (HTTPS_PROXY). For each connection KEYRING asks one
// question: is this host one of the CLIs I guard?
//
//   not guarded   -> pass straight through (KEYRING doesn't govern unguarded traffic)
//   guarded:
//     Block       -> refuse
//     Allow       -> pass
//     Ask Valiron -> check the agent's trust:
//                      trusted        -> pass
//                      untrusted      -> refuse
//                      risky/unknown  -> hold and ask a human (Slack / dashboard)
//
// It never decrypts TLS — it sees only host:port from the CONNECT line.
require('./env').loadDotEnv();
const http = require('http');
const net = require('net');
const core = require('./core');
const ap = require('./approver');
const slack = require('./slack');
const trust = require('./trust');

const TASK = process.env.KEYRING_TASK || 'default';
const TIMEOUT = parseInt(process.env.KEYRING_APPROVAL_TIMEOUT || '300000', 10);
const AUTO = process.env.KEYRING_AUTO_APPROVE === '1';
const PORT = parseInt(process.env.KEYRING_PROXY_PORT || '8080', 10);

function dashboardUrl() {
  return core.getRuntimeConfig().dashboardUrl || process.env.KEYRING_DASHBOARD_URL || undefined;
}
// Which CLI owns this host? Per-request header wins, else the known host->CLI map.
function inferCli(host, headers = {}) {
  return headers['x-keyring-cli'] || core.cliForHost(host);
}
// Which agent is this traffic? Per-request header, then the proxy's env, then the task binding.
function inferAgent(headers = {}, task) {
  return headers['x-keyring-agent'] || headers['x-agent-id'] || process.env.KEYRING_AGENT_ID || (task && task.agentId) || undefined;
}
function refuse(sock, code, reason) {
  try { sock.write(`HTTP/1.1 ${code} ${reason}\r\n\r\n`); } catch (e) {}
  sock.destroy();
}
function tunnel(clientSocket, head, host, port) {
  const upstream = net.connect(port, host, () => {
    clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-agent: keyring\r\n\r\n');
    if (head && head.length) upstream.write(head);
    upstream.pipe(clientSocket);
    clientSocket.pipe(upstream);
  });
  upstream.on('error', () => refuse(clientSocket, 502, 'Upstream Error'));
  clientSocket.on('error', () => upstream.destroy());
}

const server = http.createServer((req, res) => {
  res.writeHead(405, { 'content-type': 'text/plain' });
  res.end('KEYRING is a CONNECT proxy. Point your agent at it: HTTPS_PROXY=http://host:' + PORT + '\n');
});

server.on('connect', async (req, clientSocket, head) => {
  const [host, portStr] = req.url.split(':');
  const port = parseInt(portStr || '443', 10);
  const cli = inferCli(host, req.headers);

  // 1) Not a guarded CLI -> KEYRING doesn't govern it. Pass through.
  if (!cli) return tunnel(clientSocket, head, host, port);

  const accessRule = core.getAccessRule(cli) || core.ensureAccessRule(cli);
  const agentId = inferAgent(req.headers, core.getTask(TASK));

  // 2) Kill-switch: the task this proxy enforces must be active.
  const task = core.getTask(TASK);
  if (!task || task.status !== 'active') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'task_not_active', agentId });
    return refuse(clientSocket, 403, 'Task Not Active');
  }

  // 3) Block — refuse outright.
  if (accessRule.proxy === 'denied') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'access_disabled', agentId });
    core.recordBehavior(agentId, { host, cli, event: 'blocked_untrusted' });
    return refuse(clientSocket, 403, `Access Disabled (${cli})`);
  }

  // 4) Allow — pass through, logged.
  if (accessRule.proxy === 'allowed') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: 'cli_allowed', approver: 'policy', agentId });
    core.recordBehavior(agentId, { host, cli, event: 'allowed' });
    return tunnel(clientSocket, head, host, port);
  }

  // 5) Ask Valiron — the agent's trust tier decides.
  const decision = await trust.evaluate(agentId, { chain: process.env.VALIRON_CHAIN });
  const meta = { agentId: agentId || undefined, tier: decision.tier, risk: decision.risk, route: decision.route, score: decision.score };

  if (decision.action === 'block') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'agent_untrusted', ...meta });
    core.recordBehavior(agentId, { host, cli, event: 'blocked_untrusted', ...meta });
    return refuse(clientSocket, 403, 'Agent Untrusted');
  }

  if (decision.action === 'auto') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: 'trusted_auto_approved', approver: `valiron:${decision.tier || 'trusted'}`, ...meta });
    core.recordBehavior(agentId, { host, cli, event: 'allowed', ...meta });
    return tunnel(clientSocket, head, host, port);
  }

  // human / pending -> hold and ask a human.
  const recent = core.getAudit(TASK);
  const ctx = {
    cli, host, taskId: TASK,
    invoker: process.env.SUDO_USER || process.env.USER || undefined,
    recentApproved: recent.filter(e => e.decision === 'allowed').length,
    recentDenied: recent.filter(e => e.decision === 'denied').length,
    dashboardUrl: dashboardUrl(),
    trust: meta
  };
  let appr = ap.findApproval(TASK, host);
  if (appr && appr.status === 'denied') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'approval_denied', approver: appr.approver, ...meta });
    return refuse(clientSocket, 403, 'Denied By Human');
  }
  if (!appr || appr.status === 'pending') {
    const pending = appr || ap.createPending(TASK, host, { cli, agentId: agentId || undefined, tier: decision.tier, risk: decision.risk, route: decision.route });
    slack.notify(pending, ctx).then(r => {
      if (r && r.ok) ap.attachSlackTarget(pending.id, r.channel, r.ts);
      else if (r && r.error && r.error !== 'slack_disabled') process.stderr.write(`[KEYRING] slack notify failed: ${r.error}\n`);
    }).catch(e => process.stderr.write(`[KEYRING] slack notify threw: ${e.message}\n`));
    process.stderr.write(`\n[KEYRING] approval needed: ${pending.id}  agent=${agentId || '?'} cli=${cli} host=${host}\n          approve:  keyring approve --id ${pending.id}\n`);
    if (AUTO) ap.resolve(pending.id, 'approved', 'auto');
    const result = await ap.waitFor(pending.id, TIMEOUT);

    if (slack.isEnabled()) {
      const full = ap.getApproval(pending.id);
      const target = full && full.slack;
      if (target && target.channel && target.ts) {
        const status = result.status === 'approved' ? 'approved' : 'denied';
        slack.update(target, pending, status, result.approver || (result.status === 'timeout' ? 'timeout' : 'unknown'), ctx).catch(() => {});
      }
    }
    if (result.status !== 'approved') {
      core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: result.status === 'timeout' ? 'approval_timeout' : 'approval_denied', approver: result.approver, ...meta });
      core.recordBehavior(agentId, { host, cli, event: 'human_denied', ...meta });
      return refuse(clientSocket, 403, 'Not Approved');
    }
    appr = result;
  }
  // re-check the kill-switch after waiting
  const t2 = core.getTask(TASK);
  if (!t2 || t2.status !== 'active') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'task_not_active', ...meta });
    return refuse(clientSocket, 403, 'Task Not Active');
  }
  core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: 'approved', approver: appr.approver, ...meta });
  core.recordBehavior(agentId, { host, cli, event: 'allowed', ...meta });
  return tunnel(clientSocket, head, host, port);
});

server.listen(PORT, () => {
  try { core.setRuntimeConfig({ proxyTask: TASK, proxyPort: PORT, proxyStartedAt: Date.now() }); } catch (e) {}
  process.stderr.write(`[KEYRING] egress proxy listening on :${PORT}  (task=${TASK})\n`);
  if (!process.env.SLACK_BOT_TOKEN) process.stderr.write(`[KEYRING] local approver mode (no SLACK_BOT_TOKEN). Approve with: keyring approve --id <id>\n`);
});
