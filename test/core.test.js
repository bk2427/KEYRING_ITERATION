// Core state: tasks, host->CLI mapping, guarded CLIs, agents, trust, behavior, audit.
const os = require('os');
const path = require('path');
process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-core-test-' + Date.now() + '.json');
const core = require('../src/core');
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

// --- tasks ---
core.createTask('t1');
ok('task active', core.getTask('t1').status === 'active');
core.setTaskAgent('t1', '25459');
ok('task agent bound', core.getTask('t1').agentId === '25459');
core.cancelTask('t1');
ok('task cancel = kill switch', core.getTask('t1').status === 'cancelled');
core.createTask('t2', 0.02); // 20ms ttl

// --- host -> CLI mapping ---
ok('github -> gh', core.cliForHost('api.github.com') === 'gh');
ok('railway wildcard -> railway', core.cliForHost('backboard.railway.com') === 'railway');
ok('aws wildcard -> aws', core.cliForHost('s3.amazonaws.com') === 'aws');
ok('unknown host -> undefined (pass-through)', core.cliForHost('example.com') === undefined);
ok('knownClis includes common tools', core.knownClis().includes('gh') && core.knownClis().includes('railway'));

// --- guarded CLIs (the 3-state security) ---
const g = core.ensureAccessRule('railway');
ok('new guard defaults to ask (requires_approval)', g.proxy === 'requires_approval');
ok('block = denied', core.denyProxyGrant('railway', { by: 't' }).proxy === 'denied');
ok('allow = allowed', core.grantProxyAccess('railway', { by: 't' }).proxy === 'allowed');
ok('ask = requires_approval', core.requireProxyApproval('railway', { by: 't' }).proxy === 'requires_approval');
ok('list shows the guard', core.listAccessRules().some(r => r.cli === 'railway'));
core.removeAccessRule('railway');
ok('remove unguards the CLI', !core.getAccessRule('railway'));

// --- registered agents ---
core.addAgent('25459', { name: 'deploy-bot' });
ok('agent registered with name', core.getAgent('25459').name === 'deploy-bot');
ok('agent appears in list', core.listAgents().some(a => a.agentId === '25459'));
core.removeAgent('25459');
ok('agent removed', !core.getAgent('25459'));

// --- trust snapshots + behavioral ledger ---
core.recordTrust('25464', { tier: 'BAA', risk: 'YELLOW', route: 'sandbox', action: 'human' });
ok('trust snapshot persisted', core.getTrust('25464').tier === 'BAA');
core.recordBehavior('25464', { event: 'allowed', host: 'x' });
core.recordBehavior('25464', { event: 'blocked_untrusted', host: 'y' });
ok('behavior ledger records events', core.getBehavior('25464').length === 2);
ok('no behavior for unknown agent', core.getBehavior('nope').length === 0);

// --- audit ---
core.addAudit({ taskId: 'tA', host: 'h', decision: 'allowed', reason: 'r' });
core.addAudit({ taskId: 'tB', host: 'h2', decision: 'denied', reason: 'r2' });
ok('audit filters by task', core.getAudit('tA').length >= 1 && core.getAudit('tA').every(e => e.taskId === 'tA'));

setTimeout(() => {
  ok('task expires by ttl', core.getTask('t2').status === 'expired');
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}, 40);
