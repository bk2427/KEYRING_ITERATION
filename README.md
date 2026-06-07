# KEYRING

**Guard your AI agents' CLI calls with Valiron trust ratings + Slack approvals.**

KEYRING sits between your AI agents and the tools they use (railway, gh, aws, …). You choose which
CLIs to **guard**; for each guarded call, KEYRING decides whether to let it through, ask you, or
block it — using [Valiron](https://valiron.co)'s trust rating of the agent. Your credentials never
leave your machine.

---

## ⚡ Run the demo (2 minutes, no setup, no keys)

**Prerequisites:** Node 18+ (that's it — KEYRING has zero npm dependencies, and the demo needs no
API keys; Valiron trust ratings are public reads).

```bash
git clone <this-repo-url> keyring && cd keyring

npm run setup        # prepares a clean board + starts the proxy & dashboard
npm run demo:tests   # runs the narrated agent tests
npm run stop         # stops everything when you're done
```

Open **http://localhost:3000** alongside the terminal to watch it live. `npm run demo:tests` walks
through five scenarios and prints the context (the agent, its Valiron rating, what KEYRING does and
why). It **pauses once** — at the risky-agent test — and asks you to approve from the dashboard's
**Pending Approvals** panel; then it continues.

Want it fully hands-free? `AUTO=1 npm run demo:tests` (auto-approves the risky one).

### What the demo shows
| Test | Agent | Valiron says | KEYRING does |
|---|---|---|---|
| 1 | trusted `25459` | route `prod` → AUTO | ✅ auto-allowed |
| 2 | risky `25464` | route `sandbox` → HUMAN | ⏸ held → **you approve** → ✅ |
| 3 | risky `25464` under **Strict** policy | → BLOCK | ⛔ blocked, no human |
| 4 | trusted `25459`, CLI set to **Block** | — | ⛔ refused (Block beats trust) |
| 5 | unguarded `example.com` | — | ➡️ passes through (not governed) |

---

## How it works

> An agent makes a web call → KEYRING asks: *is this host one of the CLIs I guard?*
>
> | | |
> |---|---|
> | **Not guarded** | pass straight through (KEYRING doesn't govern ungarded traffic) |
> | **Guarded → Block** | refuse |
> | **Guarded → Allow** | pass |
> | **Guarded → Ask Valiron** | check the agent's trust: **trusted → pass · risky/unknown → ask you (Slack/dashboard) · untrusted → block** |

The agent doesn't know KEYRING exists — its traffic is pointed at KEYRING via `HTTPS_PROXY`, and
KEYRING gates by destination host. It never decrypts TLS.

### Putting a real agent under KEYRING
```bash
keyring guard add gh                                    # guard a CLI (defaults to "Ask Valiron")
keyring agent add 25459 --name deploy-bot               # register an agent
keyring run --agent 25459 -- <your agent command>       # e.g. python my_agent.py / claude / node bot.js
```
`keyring run` sets `HTTPS_PROXY` + the agent identity and execs your command — no sudo, any OS.

---

## Optional config (`.env`)

The demo needs **nothing**. To enable the extras, copy `.env.example` to `.env` and fill in:

- **Slack approvals** — `SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET`, `SLACK_APPROVAL_CHANNEL`.
  Without them, approvals happen in the dashboard / CLI (`keyring approve --id <id>`).
  *(For clickable Slack Allow/Deny links the dashboard must be reachable at `KEYRING_DASHBOARD_URL`;
  see "Known limitation" below.)*
- **Your own Valiron operator key** — `VALIRON_OPERATOR_KEY` (only needed for Pro features like
  sandbox re-grading; basic trust lookups are public).

`.env` is gitignored and never committed.

---

## Trust policy (Valiron)

`Ask Valiron` maps an agent's Valiron route/tier to an action. Switch your risk appetite live:

```bash
keyring policy show
keyring policy set --profile strict        # balanced | strict | permissive
keyring trust 25459                        # an agent's tier/route + the KEYRING action it triggers
```

Trust is **fail-closed**: if Valiron is unreachable, "Ask Valiron" calls fall back to human
approval, never silent allow. **Two tiers of value:** agents *without* a Valiron identity are still
gated by per-CLI rules + human approval (no blockchain needed); agents *with* a Valiron rating get
auto-allow / block on top.

---

## Commands

```
guard add|list|set|remove <cli> [--mode block|ask|allow]   guard a CLI / set its security
agent add|list|remove <id> [--name <name>]                 register your agents
run [--agent <id>] -- <cmd>                                 run an agent through KEYRING
trust <agentId> · policy show|set|reset                     Valiron trust + policy
proxy [--task <id>] [--port 8080] · serve [--port 3000]     runtime
pending · approve --id <id> · deny --id <id> · log          approvals + audit
slack status|test
```

Run `node bin/keyring` with no args for the full help.

---

## Layout

```
bin/keyring             the CLI
src/proxy.js            the gating proxy (guard check + pass-through)
src/core.js             state: tasks, guarded CLIs, agents, trust, audit
src/valiron.js          Valiron trust client
src/policy.js           trust-tier policy (balanced/strict/permissive)
src/trust.js            trust orchestrator (lookup -> decide, fail-closed)
src/slack.js            Slack approval messages
src/server.js           dashboard + approval API
public/dashboard.html   Your Agents · Guarded CLIs · Agent Trust · Pending · Activity
demo/                   setup.sh · stop.sh · agent-tests.sh · simple-test.sh · DEMO-SHEET.md
test/                   core + trust-policy assertions  (npm test)
experimental/           optional macOS kernel jail + on-chain Valiron feedback (NOT wired into the
                        core product — reference only; feedback.js needs `npm i viem` to run)
```

---

## Known limitation (good first iteration target)

Clickable **Slack** Allow/Deny links require the dashboard to be reachable from Slack's servers,
which currently means a public tunnel — fine for local dev, flaky in practice. The robust fix is
**Slack Socket Mode** (an outbound websocket; no public URL). Until then, approve from the dashboard
or `keyring approve` — both always work. The dashboard updates the Slack message either way.

MIT.
