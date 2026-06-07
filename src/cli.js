// keyring CLI — guard CLIs, register/run agents, manage trust policy, run the proxy + dashboard.
const core = require('./core');
const ap = require('./approver');
const { spawnSync } = require('child_process');
require('./env').loadDotEnv();

const DEFAULT_TASK = 'default';
const argv = process.argv.slice(2);
const cmd = argv[0];
const sub = argv[1] && !argv[1].startsWith('--') ? argv[1] : null;

// everything after `--` is the agent command, untouched
const ddIdx = argv.indexOf('--');
const headArgs = ddIdx === -1 ? argv : argv.slice(0, ddIdx);
const tailArgs = ddIdx === -1 ? [] : argv.slice(ddIdx + 1);

const flags = {};
const startIdx = sub ? 2 : 1;
const stopIdx = ddIdx === -1 ? headArgs.length : ddIdx;
for (let i = startIdx; i < stopIdx; i++) {
  if (headArgs[i].startsWith('--')) {
    const key = headArgs[i].slice(2);
    const val = (headArgs[i + 1] && !headArgs[i + 1].startsWith('--')) ? headArgs[++i] : true;
    flags[key] = val;
  }
}
const die = m => { console.error('error: ' + m); process.exit(1); };
const ok = o => { console.log(typeof o === 'string' ? o : JSON.stringify(o, null, 2)); };
const arg2 = () => (argv[2] && !argv[2].startsWith('--')) ? argv[2] : (flags.name || flags.id || flags.cli || null);

if (process.env.KEYRING_DASHBOARD_URL) core.setRuntimeConfig({ dashboardUrl: process.env.KEYRING_DASHBOARD_URL });

const MODE_TO_PROXY = { block: 'denied', ask: 'requires_approval', allow: 'allowed' };
const proxyToMode = p => (p === 'denied' ? 'block' : (p === 'allowed' ? 'allow' : 'ask'));

switch (cmd) {
  case 'task': {
    if (sub === 'create') { if (!flags.id) die('--id required'); core.createTask(flags.id, flags.ttl ? Number(flags.ttl) : null); if (flags.agent && flags.agent !== true) core.setTaskAgent(flags.id, String(flags.agent)); ok(core.getTask(flags.id)); }
    else if (sub === 'cancel') { if (!flags.id) die('--id required'); ok(core.cancelTask(flags.id)); }
    else if (sub === 'show') { ok(core.getTask(flags.id)); }
    else die('usage: keyring task create|cancel|show --id <id> [--ttl <sec>] [--agent <id>]');
    break;
  }

  case 'guard': {
    if (sub === 'list') {
      ok(core.listAccessRules().map(r => ({ cli: r.cli, mode: proxyToMode(r.proxy) })));
    } else if (sub === 'add') {
      const name = arg2(); if (!name) die('usage: keyring guard add <cli>');
      ok(core.ensureAccessRule(name));
    } else if (sub === 'remove') {
      const name = arg2(); if (!name) die('usage: keyring guard remove <cli>');
      ok(core.removeAccessRule(name));
    } else if (sub === 'set') {
      const name = arg2(); const proxy = MODE_TO_PROXY[flags.mode];
      if (!name || !proxy) die('usage: keyring guard set <cli> --mode block|ask|allow');
      ok(proxy === 'allowed' ? core.grantProxyAccess(name, { by: 'cli' })
        : proxy === 'denied' ? core.denyProxyGrant(name, { by: 'cli' })
        : core.requireProxyApproval(name, { by: 'cli' }));
    } else die('usage: keyring guard add|list|set|remove <cli> [--mode block|ask|allow]');
    break;
  }

  case 'agent': {
    if (sub === 'add' || sub === 'register') { const id = arg2(); if (!id) die('usage: keyring agent add <agentId> [--name <name>]'); ok(core.addAgent(id, { name: flags.name && flags.name !== true ? flags.name : undefined })); }
    else if (sub === 'list') { ok(core.listAgents()); }
    else if (sub === 'remove') { const id = arg2(); if (!id) die('usage: keyring agent remove <agentId>'); ok(core.removeAgent(id)); }
    else die('usage: keyring agent add|list|remove <agentId>');
    break;
  }

  case 'trust': {
    const agentId = (sub && sub !== 'check') ? sub : (flags.agent || flags.id);
    if (!agentId) die('usage: keyring trust <agentId> [--chain <chain>]');
    require('./trust').evaluate(String(agentId), { chain: (flags.chain && flags.chain !== true) ? flags.chain : process.env.VALIRON_CHAIN })
      .then(d => ok({ agentId: d.agentId, tier: d.tier, risk: d.risk, route: d.route, score: d.score, action: d.action, reason: d.reason }))
      .catch(e => die(e.message));
    break;
  }

  case 'policy': {
    const policy = require('./policy');
    if (!sub || sub === 'show') {
      const p = policy.loadPolicy();
      ok({ profile: p.profile, autoMinTier: p.autoMinTier, autoMaxRisk: p.autoMaxRisk, blockMaxTier: p.blockMaxTier, blockRisk: p.blockRisk, failClosed: p.failClosed });
    } else if (sub === 'set') {
      const patch = {};
      if (flags.profile && flags.profile !== true) { if (!policy.PROFILES[flags.profile]) die('unknown profile. options: ' + Object.keys(policy.PROFILES).join(', ')); patch.profile = flags.profile; }
      for (const [flag, key] of [['auto-min-tier', 'autoMinTier'], ['auto-max-risk', 'autoMaxRisk'], ['block-max-tier', 'blockMaxTier'], ['block-risk', 'blockRisk']]) if (flags[flag] && flags[flag] !== true) patch[key] = String(flags[flag]).toUpperCase();
      if (!Object.keys(patch).length) die('usage: keyring policy set --profile balanced|strict|permissive');
      core.setRuntimeConfig({ valironPolicy: { ...(core.getRuntimeConfig().valironPolicy || {}), ...patch } });
      ok(policy.loadPolicy());
    } else if (sub === 'reset') { core.setRuntimeConfig({ valironPolicy: {} }); ok(policy.loadPolicy()); }
    else die('usage: keyring policy show|set|reset');
    break;
  }

  case 'approve': { if (!flags.id) die('--id required'); ok(ap.resolve(flags.id, 'approved', flags.by || 'cli')); break; }
  case 'deny':    { if (!flags.id) die('--id required'); ok(ap.resolve(flags.id, 'denied', flags.by || 'cli')); break; }
  case 'pending': {
    const list = ap.listPending(flags.task || undefined);
    if (flags.idonly) ok(list.length ? list[list.length - 1].id : ''); else ok(list);
    break;
  }
  case 'reset-approvals': {
    const { update } = require('./store');
    const taskId = flags.task && flags.task !== true ? flags.task : null;
    const host = flags.host && flags.host !== true ? flags.host : null;
    const cleared = update(s => { let n = 0; for (const [id, a] of Object.entries(s.approvals || {})) if ((!taskId || a.taskId === taskId) && (!host || a.host === host)) { delete s.approvals[id]; n++; } return n; });
    ok({ cleared, task: taskId || 'all', host: host || 'all' });
    break;
  }
  case 'log': { ok(core.getAudit(flags.task || undefined)); break; }

  case 'run': {
    // Point the agent's web traffic at KEYRING and tag its identity, then run it. No sudo.
    if (!tailArgs.length) die('usage: keyring run [--agent <id>] [--task <id>] [--proxy-port <p>] -- <command> [args...]');
    const rc = core.getRuntimeConfig();
    const proxyPort = String(flags['proxy-port'] || process.env.KEYRING_PROXY_PORT || rc.proxyPort || '8080');
    const taskId = flags.task || process.env.KEYRING_TASK || rc.proxyTask || DEFAULT_TASK;
    const agentId = (flags.agent && flags.agent !== true) ? String(flags.agent) : (process.env.KEYRING_AGENT_ID || null);
    let task = core.getTask(taskId);
    if (!task || task.status !== 'active') task = core.createTask(taskId);
    if (agentId) core.setTaskAgent(taskId, agentId);
    const proxyUrl = `http://127.0.0.1:${proxyPort}`;
    const [bin, ...rest] = tailArgs;
    const env = { ...process.env, HTTP_PROXY: proxyUrl, HTTPS_PROXY: proxyUrl, http_proxy: proxyUrl, https_proxy: proxyUrl, KEYRING_TASK: taskId, ...(agentId ? { KEYRING_AGENT_ID: agentId } : {}) };
    core.addAudit({ taskId, host: null, decision: 'invoked', reason: 'agent_run', agentId: agentId || undefined, argv: rest });
    process.stderr.write(`[KEYRING] running \`${bin}\`${agentId ? ` as agent ${agentId}` : ''} via proxy ${proxyUrl} (task ${taskId})\n`);
    const r = spawnSync(bin, rest, { stdio: 'inherit', env });
    if (r.error && r.error.code === 'ENOENT') die(`command not found: ${bin}`);
    process.exit(r.status === null ? 1 : r.status);
    break;
  }

  case 'proxy': {
    if (flags.task) process.env.KEYRING_TASK = flags.task;
    if (flags.port) process.env.KEYRING_PROXY_PORT = String(flags.port);
    if (!process.env.KEYRING_TASK) process.env.KEYRING_TASK = DEFAULT_TASK;
    require('./proxy');
    break;
  }
  case 'serve': {
    if (flags.port) process.env.KEYRING_SERVER_PORT = String(flags.port);
    if (flags.task) process.env.KEYRING_TASK = flags.task;
    require('./server');
    break;
  }

  case 'slack': {
    const slack = require('./slack');
    if (sub === 'test') {
      if (!slack.isEnabled()) die('SLACK_BOT_TOKEN not set. set it in your shell or .env and re-run.');
      if (!process.env.SLACK_APPROVAL_CHANNEL) die('SLACK_APPROVAL_CHANNEL not set.');
      slack.test().then(r => { if (r.ok) { ok({ ok: true, posted_to: process.env.SLACK_APPROVAL_CHANNEL, channel: r.channel, ts: r.ts }); } else die('slack post failed: ' + r.error); }).catch(e => die('slack threw: ' + e.message));
    } else if (sub === 'status') {
      ok({ enabled: slack.isEnabled(), token_set: !!process.env.SLACK_BOT_TOKEN, channel_set: !!process.env.SLACK_APPROVAL_CHANNEL, signing_secret_set: !!process.env.SLACK_SIGNING_SECRET, channel: process.env.SLACK_APPROVAL_CHANNEL || null });
    } else die('usage: keyring slack test|status');
    break;
  }

  default:
    ok([
      'keyring — guard your agents\' CLI calls with Valiron trust + Slack approvals',
      '',
      'guarded CLIs:',
      '  guard add <cli>                       guard a CLI (defaults to "Ask Valiron")',
      '  guard list                            list guarded CLIs and their mode',
      '  guard set <cli> --mode block|ask|allow   set a CLI\'s security',
      '  guard remove <cli>                    stop guarding a CLI',
      '',
      'agents:',
      '  agent add <id> [--name <name>]        register an agent (Valiron id or any handle)',
      '  agent list | agent remove <id>',
      '  run [--agent <id>] -- <cmd>           run an agent through KEYRING (sets HTTPS_PROXY + identity)',
      '',
      'trust policy (Valiron):',
      '  trust <agentId>                       show an agent\'s tier/route + KEYRING action',
      '  policy show | set --profile <p> | reset',
      '',
      'runtime:',
      '  proxy [--task <id>] [--port 8080]     run the gating proxy',
      '  serve [--port 3000]                   run the dashboard + approval server',
      '',
      'approvals + audit:',
      '  pending | approve --id <id> | deny --id <id> | reset-approvals [--host <h>]',
      '  log [--task <id>]',
      '',
      'slack:',
      '  slack status | slack test'
    ].join('\n'));
}
