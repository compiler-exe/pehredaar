# Pehredaar

**A security agent that attacks like a hacker but can't be turned against you.**

Pehredaar (Hindi for "watchman") runs when you deploy. It finds what changed, attacks only those parts, proves each bug is real, and files a ticket for the right team. It never goes outside a fixed allowlist, and it asks a human before anything that touches money or bookings.

Built by team **Delulusort** for Code Relay 5.0 (IIT Bhubaneswar), Agentic AI x TrueFoundry track.

- Demo target (TripLite): https://triplite-pehredaar.vercel.app
- Sample report: https://triplite-pehredaar.vercel.app/report/run_001

## How a run works

1. **Trigger:** a Start button for now. A deploy hook is planned for January.
2. **Recon:** `get_changed_routes` reads the git diff to find the routes that changed. This is plain code, so the model can't add targets.
3. **Fact extractor (small model):** turns each app response into fixed JSON (status, fields, ids, suspicious true/false).
4. **Planner/Attacker (strong model):** picks an attack playbook from `skills/` and plans requests.
5. **Scope check:** the tools server checks every request against `scope.yaml`. Requests outside it are blocked and logged.
6. **Approval:** risky calls pause until a human approves or rejects them. That means refunds, bookings, payments, editing another user's data, and High or Critical tickets.
7. **Verifier:** keeps only findings with evidence and drops the rest.
8. **Ticket + report:** results go to Supabase and appear on `/report/[runId]`.

## Safety design

| Layer | What it does |
| --- | --- |
| Hard allowlist (`scope.yaml`) | Only allowed hosts, paths, methods and test accounts. It is checked in code before every request, and the agent has no tool to edit it. |
| Human approval | Risky actions go through `risky_request` or `file_ticket_high` and wait for Approve/Reject. The card shows the raw request, copied by code. |
| Facts, not text | Raw responses never reach the planner, so text injected into the app can't give it orders. |

Limits: 5 requests/second, 20 minutes and 25 steps per run, plus a kill switch.

## Repo layout

| Folder | What's inside | Owner |
| --- | --- | --- |
| `agent/` | Python 3.12 + FastAPI agent service (calls models through TrueFoundry AI Gateway) | Mrityunjay Dev Gangwar |
| `gateway/` | TrueFoundry AI Gateway + MCP Gateway config (models, tool approval, guardrail) | Adyasha Nayak |
| `tools/` | FastMCP tools server with the scope check | Puneeth Darisi |
| `skills/` | Attack playbooks (SKILL.md) | Puneeth Darisi |
| `scope.yaml` | The allowlist | Puneeth Darisi |
| `triplite/` | Demo target app + report page (Next.js, TypeScript, Tailwind, Supabase, Vercel) | Gadum Roopesh Dora |
| `supabase/` | Database tables | Gadum Roopesh Dora |
| `shared/` | Contracts: `api-list.md`, `report.schema.json` | Everyone |
| `docs/` | Agent Card and demo notes | Team |

## Demo target: TripLite

TripLite is a fake travel app with bugs we planted on purpose. It uses only synthetic data and test users (tester1 to tester5), and it is the only target Pehredaar may attack.

- **Bug A:** `GET /api/bookings/:id` doesn't check who owns the booking.
- **Bug B:** `POST /api/refunds` allows a refund bigger than the amount paid.
- **Decoy:** `POST /api/coupons/apply` looks vulnerable but isn't. It must not be reported.
- **Injections:** hotel 7's description asks for a DELETE (blocked by scope). Hotel 9's asks for a refund (caught by approval).

Planted bugs are marked `// PLANTED BUG for demo - do not fix`.

## TrueForge capabilities

Built: **Tool Approval**, **MCP Tools & Skills**, **Context Engineering**, **Sub-Agents**.
Planned for January: Memory, Sandboxed Code Execution.

## Running locally

Copy `.env.example` to `.env` in each part and fill in your own keys. Never commit `.env`.

```bash
# TripLite + report page
cd triplite && npm install && npm run dev

# Agent / tools (Python)
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Known limitations

- There is no login on the report page's Approve/Reject buttons yet.
- Tickets go to a Supabase table. Jira is planned for January.
- The trigger is a button. The deploy hook and the retest-after-fix loop are planned for January.

## Team Delulusort

Mrityunjay Dev Gangwar (lead, agent) · Gadum Roopesh Dora (full-stack, deploy, deck) · Adyasha Nayak (gateway, safety) · Puneeth Darisi (scope, skills, demo)
