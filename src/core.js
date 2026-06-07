// KEYRING core state: tasks (agent binding + kill-switch), guarded CLIs (the access rules),
// registered agents, trust snapshots, behavioral ledger, audit, runtime config.
const { load, update } = require('./store');
const now = () => Date.now();
const VALID_PROXY = new Set(['requires_approval', 'allowed', 'denied']);

// --- tasks (used to bind an agent identity to a proxy session + act as a kill-switch) ---
function createTask(id, ttlSec) {
  return update(s => {
    s.tasks[id] = { id, status: 'active', createdAt: now(), exp: ttlSec ? now() + ttlSec * 1000 : null };
    return s.tasks[id];
  });
}
function cancelTask(id) {
  return update(s => { if (s.tasks[id]) s.tasks[id].status = 'cancelled'; return s.tasks[id]; });
}
function getTask(id) {
  const t = load().tasks[id];
  if (t && t.status === 'active' && t.exp && now() > t.exp) return { ...t, status: 'expired' };
  return t;
}
function setTaskAgent(taskId, agentId) {
  return update(s => { if (s.tasks[taskId]) s.tasks[taskId].agentId = agentId; return s.tasks[taskId]; });
}

// --- host <-> CLI knowledge (lets the proxy attribute traffic to a CLI by destination host) ---
function coveredBy(parent, child) {
  if (parent === child) return true;
  if (parent.startsWith('*.')) {
    const base = parent.slice(2), suf = parent.slice(1);
    if (child === base) return true;
    if (child.endsWith(suf)) return true;
  }
  return false;
}
const DEFAULT_ALLOW_HOSTS = {
  railway: ['*.railway.com'],
  gh:      ['api.github.com', 'objects.githubusercontent.com', 'codeload.github.com'],
  aws:     ['*.amazonaws.com'],
  gcloud:  ['*.googleapis.com', '*.googleusercontent.com'],
  doctl:   ['api.digitalocean.com'],
  fly:     ['api.fly.io', '*.fly.dev'],
  heroku:  ['api.heroku.com'],
  vercel:  ['api.vercel.com', '*.vercel.app'],
  netlify: ['api.netlify.com'],
  stripe:  ['api.stripe.com'],
  npm:     ['registry.npmjs.org'],
  openai:  ['api.openai.com'],
  supabase:['*.supabase.co']
};
function cliForHost(host) {
  if (!host) return undefined;
  for (const [name, patterns] of Object.entries(DEFAULT_ALLOW_HOSTS)) {
    if (patterns.some(p => coveredBy(p, host))) return name;
  }
  return undefined;
}
function knownClis() { return Object.keys(DEFAULT_ALLOW_HOSTS); }
function hostsForCli(name) { return DEFAULT_ALLOW_HOSTS[name] || []; }

// --- guarded CLIs (a CLI's security setting: requires_approval | allowed | denied) ---
function ensureAccessRule(cli, opts = {}) {
  return update(s => {
    if (!s.accessRules) s.accessRules = {};
    if (!s.accessRules[cli]) {
      s.accessRules[cli] = {
        cli,
        proxy: opts.proxy || 'requires_approval', // default = "Ask Valiron"
        proxyGrant: null,
        lastChangedBy: opts.by || 'system',
        updatedAt: now()
      };
    }
    return s.accessRules[cli];
  });
}
function getAccessRule(cli) { return (load().accessRules || {})[cli] || null; }
function listAccessRules() { return Object.values(load().accessRules || {}); }
function removeAccessRule(cli) {
  return update(s => {
    if (s.accessRules && s.accessRules[cli]) { const r = s.accessRules[cli]; delete s.accessRules[cli]; return r; }
    return null;
  });
}
function _setProxy(cli, proxy, opts = {}) {
  if (!VALID_PROXY.has(proxy)) throw new Error('invalid_proxy_state');
  return update(s => {
    if (!s.accessRules) s.accessRules = {};
    const prev = s.accessRules[cli] || { cli, proxy: 'requires_approval', proxyGrant: null };
    s.accessRules[cli] = {
      ...prev, cli, proxy,
      proxyGrant: proxy === 'allowed' ? { grantedBy: opts.by || 'unknown', grantedAt: now() } : null,
      lastChangedBy: opts.by || 'unknown',
      updatedAt: now()
    };
    if (!s.audit) s.audit = [];
    s.audit.push({ ts: now(), cli, host: null, decision: proxy === 'denied' ? 'denied' : 'allowed', reason: `set_${proxy}`, approver: opts.by || 'dashboard' });
    if (s.audit.length > 500) s.audit = s.audit.slice(-500);
    return s.accessRules[cli];
  });
}
function grantProxyAccess(cli, opts = {})    { return _setProxy(cli, 'allowed', opts); }
function denyProxyGrant(cli, opts = {})      { return _setProxy(cli, 'denied', opts); }
function requireProxyApproval(cli, opts = {}) { return _setProxy(cli, 'requires_approval', opts); }

// --- registered agents (the user's own agents) ---
function addAgent(agentId, meta = {}) {
  return update(s => {
    if (!s.agents) s.agents = {};
    const prev = s.agents[agentId] || {};
    s.agents[agentId] = { agentId, name: meta.name || prev.name || agentId, command: meta.command != null ? meta.command : (prev.command || null), addedAt: prev.addedAt || now() };
    return s.agents[agentId];
  });
}
function listAgents() { return Object.values(load().agents || {}); }
function getAgent(agentId) { return (load().agents || {})[agentId] || null; }
function removeAgent(agentId) {
  return update(s => { if (s.agents && s.agents[agentId]) { const a = s.agents[agentId]; delete s.agents[agentId]; return a; } return null; });
}

// --- agent trust snapshots + behavioral ledger (for monitoring) ---
function recordTrust(agentId, trust) {
  if (!agentId) return null;
  return update(s => { if (!s.trust) s.trust = {}; s.trust[agentId] = { ...trust, agentId, updatedAt: now() }; return s.trust[agentId]; });
}
function getTrust(agentId) { return (load().trust || {})[agentId] || null; }
function listTrust() { return Object.values(load().trust || {}); }
function recordBehavior(agentId, ev) {
  if (!agentId) return null;
  return update(s => {
    if (!s.behavior) s.behavior = {};
    if (!s.behavior[agentId]) s.behavior[agentId] = [];
    s.behavior[agentId].push({ ts: now(), ...ev });
    if (s.behavior[agentId].length > 500) s.behavior[agentId] = s.behavior[agentId].slice(-500);
    return ev;
  });
}
function getBehavior(agentId) { return (load().behavior || {})[agentId] || []; }

// --- runtime config + audit ---
function setRuntimeConfig(patch = {}) {
  return update(s => { if (!s.runtimeConfig) s.runtimeConfig = {}; s.runtimeConfig = { ...s.runtimeConfig, ...patch, updatedAt: now() }; return s.runtimeConfig; });
}
function getRuntimeConfig() { return load().runtimeConfig || {}; }
function addAudit(ev) {
  return update(s => { if (!s.audit) s.audit = []; s.audit.push({ ts: now(), ...ev }); if (s.audit.length > 500) s.audit = s.audit.slice(-500); return ev; });
}
function getAudit(taskId) {
  const a = load().audit || [];
  return taskId ? a.filter(e => e.taskId === taskId) : a;
}

module.exports = {
  createTask, cancelTask, getTask, setTaskAgent,
  coveredBy, cliForHost, knownClis, hostsForCli,
  ensureAccessRule, getAccessRule, listAccessRules, removeAccessRule,
  grantProxyAccess, denyProxyGrant, requireProxyApproval,
  addAgent, listAgents, getAgent, removeAgent,
  recordTrust, getTrust, listTrust, recordBehavior, getBehavior,
  setRuntimeConfig, getRuntimeConfig, addAudit, getAudit
};
