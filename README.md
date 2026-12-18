# Zipia

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square)](https://www.python.org/)
[![ffuf engine](https://img.shields.io/badge/engine-ffuf%202.1-111827?style=flat-square)](https://github.com/ffuf/ffuf)
[![AI brain](https://img.shields.io/badge/brain-DeepSeek%20V4.1%20Flash%201214-06b6d4?style=flat-square)](https://opencode.ai/)


Zipia is a smart fuzzing agent: it maps the target first, uses **ffuf** for HTTP fuzzing, adds an AI brain for payload planning, review and authentication, and writes a clear report. It ships as one executable and is installed as `zipia`.

## Install in one command

```bash
git clone https://github.com/Sol0-dev/zipia.git
cd zipia
./install.sh
```

Custom install location:

```bash
PREFIX=$HOME/.local/bin ./install.sh
./install.sh --prefix /custom/bin
```

The installer checks Python 3.9+, installs missing Python packages (`requests`, `beautifulsoup4`), checks `ffuf` and `opencode`, builds one executable, installs `zipia`, and runs a self test plus `zipia doctor`.

## Start here

```bash
# One URL with FUZZ is enough. Mapping, discovery, verification, ZIPIA v7 and reports are automatic.
zipia -u 'http://target.local/search?q=FUZZ'

# Deeper run with more rounds and payloads.
zipia -u 'http://target.local/search?q=FUZZ' --try-harder

# Preview the payload plan without sending requests.
zipia -u 'http://target.local/search?q=FUZZ' --dry-run

# Quiet run for scripts.
zipia -u 'http://target.local/search?q=FUZZ' --silent

# Colorful detailed progress.
zipia -u 'http://target.local/search?q=FUZZ' -v
```

Reports are written to `runs/<timestamp>/report.md` and `report.json` (plus `html`, `pdf`, `csv`, `txt`). Use `--output DIR` to choose the folder.

Short help is available with `zipia --help`, `zipia fuzz --help`, `zipia auth --help`, and `zipia task --help`.

## Live exploration graph

A full-stack live graph web app starts automatically at run start on a free port and binds to `0.0.0.0` so it is reachable from all interfaces. No setup needed. Zipia prints:

```text
:: Graph : live at http://0.0.0.0:<port>/graph.html
```

Open that URL in a browser to watch real-time updates. On the same machine you can also use `http://127.0.0.1:<port>/graph.html`. The new lightweight full-stack workspace (`zipia_web.py`, zero external/CDN dependencies, bundled into the single executable) uses a wide left-to-right layout with a navigation rail and six live views: **Overview**, **Graph**, **Findings & Leads**, **Coverage**, **Activity**, and **Evidence & State**. It supports dark/light themes, global search, keyboard shortcuts, live SSE updates with polling fallback, and works offline as a saved `graph.html` snapshot. No JSON file polling is needed while the server runs.

The graph view provides a lightweight canvas graph with pan/zoom/fit, searchable node filters and counts, draggable nodes, node inspector with connected edges, related-neighborhood focus, minimap, and edge labels. **Findings & Leads** shows severity/confidence filters, evidence, affected endpoints, reproduction steps, PoC/request/response blocks, copy buttons and Markdown downloads. **Coverage** shows endpoint/parameter coverage, location breakdown, required test classes, completion checks and prioritized gap queue. **Evidence & State** surfaces v7 confidence levels, precision, testability decisions/deferred items, outcome/novelty caches and task checkpoints.

Read-only backend API routes: `/api/graph`, `/api/overview`, `/api/findings`, `/api/coverage`, `/api/activity`, `/api/state`, `/api/search`, `/api/node/<id>`, `/api/artifact?name=...` (strict allowlist), `/api/events` (SSE), and `/api/health`. Responses are bounded, secret-redacted and never expose arbitrary filesystem paths.

## Evidence-gated findings, PoC and edge dedup

Agent findings are **accepted only with complete request+response proof** (bound evidence). Unproven model claims are routed to `findings/leads.json` and the **Unconfirmed Leads** report section. They are never counted as findings. Every accepted finding includes a copy-paste reproducible **PoC** (curl command, raw HTTP request and expected status/markers) generated before the intent/cycle completes.

Dedup uses canonical intent keys plus exploration-graph `derived_from` / `proves` edges: a planner re-exploring the same endpoint/parameter under a reworded intent is rejected (`duplicate_explored_intent`), and findings on the same endpoint/root cause are merged into the existing finding with `occurrences` instead of creating near-duplicates.

## Passive response analysis

Every observed response (baseline, fuzz hits, authz, multi-parameter probes, captures) is passively analyzed. Discovery data is persisted on the asset graph and fed back to the planner:

- custom response headers, cookies (flags + decoded JWT header/claims), new endpoints/API routes and parameters
- secrets via known prefixes + Shannon entropy; only `sha256` hash + last-4 are stored (raw values never enter the graph/report); secrets are **flag-only** and never auto-used
- SSRF signals: in-band fingerprints and timing differentials are supporting signals; only an OOB callback correlation is marked `confirmed`
- automatic follow-ups: new endpoint → `map` intent, new parameter → scoped `fuzz` intent, JWT cookie with role claims → `authz` intent

## Request pacing / noise profile

Target HTTP requests made by Zipia (mapping, auth, agents, retester) can be paced per host with a token bucket, bounded concurrency, jitter, 429/503 `Retry-After` backoff and short GET caching/coalescing. It uses the same governor model as ARTEX egress. Default is `off` (unchanged behaviour).

```bash
zipia fuzz -u 'http://target.local/FUZZ' --noise-profile quiet
zipia task -u 'http://target.local/' --goal "..." --noise-profile balanced
ZIPIA_NOISE_PROFILE=aggressive zipia -u 'http://target.local/FUZZ'
```

Profiles: `quiet` (2 req/s per host, burst 4, 1 in flight), `balanced` (5 req/s, burst 10, 2 in flight), `aggressive` (20 req/s, burst 40, 4 in flight). `ZIPIA_TARGET_USER_AGENT` optionally sets a default User-Agent for paced requests when the caller omitted one.

## Interruptible sleep

- **Agent `sleep` tool**: `agent.sleep.SleepTool` / `run_sleep(seconds, cancel)` matches the ARTEX/Norma contract: seconds 1-3600 (clamped), read-only and concurrent, returns `slept Ns` or `sleep interrupted`.
- **Planner sleep intents**: `direction: "sleep"` with optional `seconds` waits for delayed/time-based effects, callbacks or cooldowns; the wait is interrupted immediately when the task pauses/stops and records a `tool_output` fact on completion.
- **Task/worker sleep state**: each worker exposes `sleeping`/`sleep_reason`/`sleep_until` while waiting (and records a `sleep` trace step); the task graph exposes a `sleep` state (`active`, `reason`, `started_at`, `until`) during planner idle/cooldown backoff, waking early on graph changes, timeout or Ctrl+C.

## Endpoint and parameter mapping

Mapping runs automatically before fuzzing. It checks OpenAPI/Swagger documents, same-origin links/forms, JavaScript bundles, robots/sitemap and bounded GET confirmation. The surface map records URLs, endpoints, URL parameters, all parameters (query, path, form, JSON, header, cookie), custom headers, risk tags, relationship hypotheses and a bounded pairwise probe plan.

Mapping is saved in `hits/surface_map.json` (and `hits/endpoint_map.json`) and given to the AI first so it knows what to cover before deeper testing.

## Authentication and two-account testing

```bash
# Login with an existing account.
zipia fuzz -u 'http://target.local/profile?name=FUZZ' \
  --user alice --password 'pass'

# Auto-register test accounts and check IDOR/BOLA.
zipia fuzz -u 'http://target.local/api/notes/FUZZ' --register --authz

# Two accounts with a fixed resource URL.
zipia fuzz -u 'http://target.local/api/items/FUZZ' \
  --user alice --password pass1 \
  --user2 bob --password2 pass2 \
  --authz --authz-url 'http://target.local/api/items/1'

# Bearer tokens or cookies for two users.
zipia fuzz -u 'http://target.local/api/items/FUZZ' \
  --bearer @token1.txt --user2-bearer @token2.txt --authz

# Test one parameter with bearer auth.
zipia fuzz -u 'http://target.local/api/v1/search?q=FUZZ' \
  --bearer env:TOKEN

# Test endpoints with bearer auth.
zipia fuzz -u 'http://target.local/api/v1/FUZZ' \
  --bearer env:TOKEN

# Bearer auth with automatic free model failover.
zipia fuzz -u 'http://target.local/api/items/FUZZ' \
  --bearer env:TOKEN --free

# Bearer auth with one specific model.
zipia fuzz -u 'http://target.local/api/items/FUZZ' \
  --bearer env:TOKEN \
  --model opencode/deepseek-v4.1-flash-free

zipia fuzz -u 'http://target.local/api/items/FUZZ' \
  --cookie @cookie1.txt --user2-cookie @cookie2.txt --authz
```

Bearer and cookie values can be literal values, `@file`, `env:VAR`, or `$VAR`. Secrets are redacted from normal logs and reports.

To test login/registration only:

```bash
zipia auth -u http://target.local --user alice --password pass
zipia auth -u http://target.local --register --show-credentials

# Connect auth with the shared goal
zipia auth -u http://target.local --user alice --password pass \
  --goal "Verify login works"
```

## Goal & default task connection

Every command auto-connects to the shared default task (`runs/default_task`) and has a goal:

- Pass `--goal "..."` explicitly, or inherit the previous default-task goal.
- If no goal exists yet, Zipia derives a safe goal from the target.
- `fuzz`, `auth`, `task`, and `retest` all update the default task goal/links automatically. No extra flag needed.

```bash
# Fuzz with an AI instruction/goal
zipia fuzz -u 'http://target/search?q=FUZZ' \
  --goal "focus on IDOR; avoid admin writes"

# Retest findings and continue the past run with an updated goal
zipia retest --run-dir runs/task_<timestamp> --goal "Verify findings and test remaining gaps"

# Continue with bearer auth and automatic free model failover
zipia retest --run-dir runs/task_<timestamp> --goal "Continue testing" \
  --bearer env:TOKEN --free

# Continue with cookie auth and one specific model
zipia retest --run-dir runs/task_<timestamp> --goal "Continue testing" \
  --cookie @cookie.txt \
  --model opencode/deepseek-v4.1-flash-free

# Continue with a new goal and updated bearer token
zipia retest --run-dir runs/task_<timestamp> --goal "Continue with new goal" \
  --bearer env:NEW_TOKEN

# Continue authz testing with updated bearer tokens
zipia retest --run-dir runs/task_<timestamp> --goal "Continue authz testing" \
  --bearer env:NEW_TOKEN1 --user2-bearer env:NEW_TOKEN2 --authz

# Continue with two cookies for authz testing
zipia retest --run-dir runs/task_<timestamp> --goal "Continue authz testing" \
  --cookie @cookie1.txt --user2-cookie @cookie2.txt --authz --free

# Continue a past run even when it had zero findings
zipia retest --run-dir runs/task_<timestamp> --goal "Map JavaScript and test endpoints" \
  --bearer env:TOKEN --free
```

## Models

```bash
# Auto-pick a free model and fail over if one is limited.
zipia -u 'http://target.local/FUZZ' --free

# OpenCode default provider, a specific free model, or OpenCode Go.
zipia -u 'http://target.local/FUZZ' --model opencode
zipia -u 'http://target.local/FUZZ' --model opencode/deepseek-v4.1-flash-free
zipia -u 'http://target.local/FUZZ' --model opencode-go

# List available models and free shortcuts.
zipia models
```

Default model: `opencode-go/deepseek-v4.1-flash#low` (DeepSeek V4.1 Flash 1214).

## Goal-driven planner/worker mode

```bash
zipia task -u 'http://target.local/' \
  --goal "Find and prove the vulnerability with verified evidence"

zipia task -u 'http://target.local/' \
  --goal "Test endpoint /api/items, URL parameter id, and custom header X-Debug"
```

- The planner wakes on graph changes and dispatches intents.
- 3 concurrent workers run automatically by default, no flag needed. Each worker claims one intent, runs Zipia, writes back facts/findings/activity, then stops. Use `--workers N` only if you want a different count.
- Shared asset graph + per-task exploration graph with anchors for coverage.
- Findings bind request/response evidence, mark verification/POE, and are retested later as **Still reproducible / Fixed / Cannot confirm**:

```bash
zipia retest --run-dir runs/task_<timestamp>
zipia retest --run-dir runs/task_<timestamp> --goal "Verify the finding"
```

## Main options

Core options only; everything else is automatic with sensible defaults.

```text
-u, --url URL          Target URL containing FUZZ
-X, --method METHOD    HTTP method (default GET)
-d, --data DATA        Request body containing FUZZ
-H, --header HEADER    Extra request header (repeatable)
--goal "..."           Goal / AI instruction (focus or avoid; auto-saved to default task)
--try-harder           Deeper run
--dry-run              Preview plan without sending requests
--noise-profile NAME   Target request pacing: off, quiet, balanced, aggressive
--register             Auto-create test account(s)
--user/--password      Existing account login
--user2/--password2    Second account for authz checks
--cookie/--bearer      Raw session credentials (@file, env:VAR, $VAR)
--authz                Test IDOR/BOLA between accounts
--authz-url URL        Fixed resource URL for cross-user check
--free                 Auto-pick a free model (use this OR --model, not both)
--model NAME           Choose one model (use this OR --free, not both)
--insecure             Disable TLS verification
--output DIR           Output folder (default runs/<timestamp>)
-q, --quiet, --silent  Suppress all output (equivalent flags; 0 bytes/0 lines)
  --silent-verify        Bounded self-terminating silent verification (task mode, reserved verification budget)
```

Task mode adds `--goal`, `--task-timeout`, `--once`, and `--no-retest`, and runs with 3 concurrent workers automatically. Use `--workers N` only when you want a different count.

By default `zipia task` runs **continuously**. It keeps digging after goals are proven (proofs are recorded as milestones and the goal renews) until you press **Ctrl+C**. On interrupt it stops gracefully, retests findings, and writes the report. Use `--once` to stop when goals are proven, or `--task-timeout SEC` if you want an explicit wall-clock limit.

## ZIPIA v7 upgrades (automatic, six superpowers)

ZIPIA v7 is built into Zipia and all six upgrades are **ON automatically**. No extra flag is required. Just run Zipia normally:

```bash
zipia fuzz -u 'http://target.local/' --goal "Blindly map and test the target"
```

| Superpower | Automatic | What it does in plain English |
| --- | --- | --- |
| Smart AI brain | Yes | Skips obvious rounds deterministically, sends delta-only context, groups response signatures, validates/repairs structured JSON, summarizes context overflow, and persists intent/decision caches. |
| Test, skip, or defer | Yes | Gives every candidate a clear TEST, SKIP, or DEFER decision with a reason, a confidence score, persistent skip reasons, historical feedback, and deferred re-evaluation. |
| Live coverage ledger | Yes | `zipia_coverage.py` tracks endpoints/parameters across query, path, JSON, form, header and cookie locations, required test-class matrices, deduplicated gap tasks, recovery and completion conditions. |
| Deep discovery | Yes | `zipia_mapping.py` / `zipia_wordlists.py` add subdomain inventory, historical URL collection and current-vs-historical diffs, JS lexer/AST route extraction, OpenAPI diffs, sibling/common/framework paths, response metadata, state-change remaps, and a safe metadata-only exposure inventory (config/source-control/deployment/backups/docs, no body retention). |
| Smart scheduler and chaining | Yes | Phase-aware early breadth / middle depth / late verification, conditional novelty allocation, first-class chain provenance and deduplication, prerequisite bound-evidence validation, filter-behavior probes, bounded WAF/polyglot research metadata, and activity logs. |
| Evidence and outcomes | Yes | `zipia_evidence.py` provides confirmed / likely / lead confidence levels, independent oracle corroboration, cheap anomaly retesting, baseline-drift protection, root-cause-aware dedupe with affected endpoints, reproduction history, findings/leads separation, precision tracking and outcome feedback. |

Shared persistent state lives in `<output>/state/` (override with `ZIPIA_V7_STATE_DIR`) and is managed by `zipia_state.py` with atomic writes, legacy backfill and interrupted-task recovery:

- `testability.json`
- `coverage_ledger.json`
- `outcome_ledger.json`
- `novelty_cache.json`
- `task_state.json`

Optional passive-discovery inputs: `ZIPIA_V7_ROOT_DOMAIN` (override root domain) and `ZIPIA_V7_HISTORICAL_URLS_FILE` (local scope-filtered historical URL hints). Production mapping uses bounded safe exposure probes through the egress governor (metadata-only, body/prefix discarded and never retained); tune with `ZIPIA_V7_EXPOSURE_PROBES` (default `12`, `0` disables). Cheap bounded anomaly retesting is on by default for confirmed findings with bound evidence; opt out with `ZIPIA_V7_CHEAP_RETEST=0`.

Advanced tuning for benchmark or legacy comparisons is available with environment variables only:

```bash
ZIPIA_V7_BRAIN=0 zipia fuzz -u 'http://target.local/'        # turn off one upgrade
ZIPIA_V7=0 zipia fuzz -u 'http://target.local/'              # turn off all six upgrades
```

Scheduler limits: `ZIPIA_V7_MAX_CHAIN_DEPTH` (default 2), `ZIPIA_V7_MAX_CHAIN_TASKS` (default 20), and `ZIPIA_V7_MAX_CHAIN_REQUESTS` (default 100).

New files your run can produce:

- `coverage_ledger.json` - endpoints, parameters, headers, cookies, categories, auth contexts, and status
- `testability_ledger.json` - TEST, SKIP, and DEFER decisions in task mode (legacy compatibility path)
- `brain/decision_cache.json` - cached AI decisions for faster, cheaper reruns (legacy compatibility path)
- `findings/outcome_feedback.json` - confirmed outcomes that guide future testing (legacy compatibility path)
- `state/testability.json`, `state/coverage_ledger.json`, `state/outcome_ledger.json`, `state/novelty_cache.json`, `state/task_state.json` - shared canonical v7 persistent state layer

Every upgrade is deterministic first, evidence driven, and safe by default. Unsupported claims stay in `findings/leads.json` and are never counted as confirmed findings.

## Utility commands

```bash
zipia doctor      # check environment and dependencies
zipia models      # list available models and free shortcuts
zipia examples    # copy/paste examples
```

Use Zipia only against systems you are explicitly authorized to test.


## Silent verification semantics

- `-q`, `--quiet` and `--silent` are equivalent aliases: they suppress all progress and error output (0 bytes/0 lines).
- `zipia task ... --silent-verify` (or `--silent` / `--once --silent`) runs a fast, bounded, self-terminating verification pass with a reserved verification budget, writes complete artifacts (`report.json`, `report.md`, graphs, findings) even when the planning budget expires, and exits cleanly.
