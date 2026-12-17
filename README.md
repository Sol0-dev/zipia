# Zipia

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square)](https://www.python.org/)
[![ffuf engine](https://img.shields.io/badge/engine-ffuf%202.1-111827?style=flat-square)](https://github.com/ffuf/ffuf)
[![AI brain](https://img.shields.io/badge/brain-DeepSeek%20V4.1%20Flash%201214-06b6d4?style=flat-square)](https://opencode.ai/)
[![Install](https://img.shields.io/badge/install-one%20command-059669?style=flat-square)](#install-in-one-command)

[benchmark-link]: benchmark/dashboard.html

![zipia banner](assets/banner.svg)

Zipia is a smart fuzzing tool that maps the target surface first, keeps **ffuf** as the fuzzing engine and adds an AI brain on top. The brain plans payloads, reviews results across several rounds, removes noise, authenticates when needed, and tests authorization differences between accounts. It ships as one executable and is also installed as `zipia`.

## What it does

- Automatically maps URLs, endpoints, URL parameters, parameters and custom headers first for recon and coverage, then lets the AI brain intake that surface before deeper fuzzing
- Starts a live interactive exploration graph at run start (graph.html + graph.json) that updates in real time
- Risk-ranks targets before fuzzing (BOLA/object-id, SSRF, LFI, injection, state-changing, admin/auth)
- Seeds the state graph with mapped endpoints, parameters and relationship hypotheses
- Runs bounded pairwise multi-parameter probes without combinatorial explosion
- Uses ffuf for the actual HTTP fuzzing through `-input-cmd`
- Generates context aware payloads and chains follow up rounds
- Reduces false positives with baseline comparison, canaries and deterministic checks
- Logs in automatically through HTML forms or JSON APIs
- Tests IDOR/BOLA with two accounts, using passwords, bearer tokens or cookies
- Supports OWASP Top 10 2025 and API Security Top 10 2023 deep scans
- Uses SecLists automatically and accepts any custom wordlist
- Confirms SSRF with `interactsh-client` out of band callbacks
- Writes clear Markdown, JSON, HTML and PDF reports
- Works with OpenCode Go, OpenCode default, free models, or any OpenAI compatible provider

## Install in one command

```bash
git clone https://github.com/Sol0-dev/zipia.git
cd zipia
./install.sh
```

The installer checks Python 3.9+, installs missing Python packages, checks `ffuf`, `opencode`, optional `interactsh-client` and SecLists, builds one executable, installs `zipia`, and runs a self test plus `zipia doctor`.

Custom install location:

```bash
PREFIX=$HOME/.local/bin ./install.sh
./install.sh --prefix /custom/bin
```

If `/usr/local/bin` is not writable, the installer falls back to `~/.local/bin` and prints the PATH command if needed.

After install:

```bash
zipia doctor       # environment check and install tips
zipia models       # list available models and free model shortcuts
zipia examples     # copy and paste command examples
```

Requirements: `python3` 3.9+, `requests`, `beautifulsoup4`, `ffuf`, and `opencode` logged in to OpenCode Go for the default brain. `interactsh-client` and SecLists are optional and auto detected. Custom OpenAI compatible APIs work with `--api-base` and do not need OpenCode.

Manual install:

```bash
python3 build_single.py
cp dist/zipia /usr/local/bin/zipia
chmod +x /usr/local/bin/zipia
```

## First run

```bash
# Basic scan. Mark the variable part with FUZZ.
zipia -u 'http://target.local/search?q=FUZZ'

# Deeper scan with more payloads and follow up rounds.
zipia -u 'http://target.local/search?q=FUZZ' --try-harder

# Preview payloads without sending requests.
zipia -u 'http://target.local/search?q=FUZZ' --dry-run

# Quiet mode for scripts.
zipia -u 'http://target.local/search?q=FUZZ' --silent --rounds 2 --count 8

# Verbose mode shows a lively color-coded terminal view (stages, map, targets, findings).
zipia -u 'http://target.local/search?q=FUZZ' -v
```

Reports are written to `runs/<timestamp>/report.md` and `report.json`. Verbose color can be disabled with `NO_COLOR=1` or `ZIPIA_COLOR=0`.

Beginner help stays short: `zipia --help`, `zipia fuzz --help`, and `zipia auth --help`. Use `zipia fuzz --help-all` or `zipia auth --help-all` when you need the complete flag reference.

## Endpoint and parameter mapping

Zipia maps the authorized attack surface automatically before any testing or fuzzing. Discovery checks OpenAPI/Swagger documents first, then same-origin links/forms, JavaScript bundles, robots/sitemap and bounded GET confirmation. The inventory explicitly records URLs, endpoints, URL parameters, all parameters (query, path, form, JSON, header, cookie) and custom request/response headers, with risk tags (BOLA/object-id, SSRF, LFI, injection/SQLi/XSS, state-changing, admin/auth) before spending fuzzing or LLM budget.

```bash
# Normal run: map automatically first, then fuzz the mapped endpoints/parameters.
zipia 'http://target.local/search?q=FUZZ'

# Mapping uses your authenticated session automatically when credentials are given.
zipia 'http://target.local/search?q=FUZZ' --user alice --password pass

# The AI brain receives the mapped surface first, then plans coverage and deep probes.
# Mapping is saved for audit and coverage metrics on every run.

# Disable automatic mapping or pairwise interaction probes for a focused run.
zipia 'http://target.local/search?q=FUZZ' --no-map --no-pairwise
```

The run directory keeps `hits/surface_map.json` with `urls`, `endpoints`, `url_parameters`, `parameters`, `custom_headers`, risk tags, relationship hypotheses and a bounded pairwise test plan, plus `hits/endpoint_map.json` for compatibility. The AI planner receives this recon intake first so it knows what to cover before fuzzing deeper.

A live graph server starts automatically when Zipia starts and prints `:: Graph : live at http://127.0.0.1:<port>/graph.html` (for example `:: Graph : live at http://127.0.0.1:41234/graph.html`). Open that URL to watch nodes and edges appear in real time as mapping, probing, responses, observations and findings are added. The final snapshot is always saved as `graph.html` and `graph.json` in the run folder, and the graph page polls `graph.json` every second while the server is running. It supports pan, zoom, type filters, search, minimap navigation and a node details inspector. Reports include endpoint/parameter coverage, map completeness, cross-endpoint chain depth and time-to-map metrics. Relationship edges are hypotheses until a verified test exercises them.

## Login and two account testing

```bash
# Log in with an existing account.
zipia fuzz -u 'http://target.local/profile?name=FUZZ' \
  --user alice --password 'pass'

# Let it register its own test accounts and check IDOR/BOLA.
zipia fuzz -u 'http://target.local/api/notes/FUZZ' --register --authz

# Test two accounts with a fixed resource URL.
zipia fuzz -u 'http://target.local/api/items/FUZZ' \
  --user alice --password pass1 \
  --user2 bob --password2 pass2 \
  --authz --authz-url 'http://target.local/api/items/1'

# Test with two bearer tokens or two cookies.
zipia fuzz -u 'http://target.local/api/items/FUZZ' \
  --user1-bearer @token1.txt --user2-bearer @token2.txt --authz --authz-only

zipia fuzz -u 'http://target.local/api/items/FUZZ' \
  --user1-cookie @cookie1.txt --user2-cookie @cookie2.txt --authz --authz-only
```

Bearer and cookie values can be literal values, `@file`, `env:VAR`, or `$VAR`. Secrets are redacted from normal logs and reports.

## Free models and OpenCode default

```bash
# Auto pick a free model and fail over if one is limited.
zipia -u 'http://target.local/FUZZ' --free

# OpenCode default provider (free models) or OpenCode Go free first.
zipia -u 'http://target.local/FUZZ' --model opencode
zipia -u 'http://target.local/FUZZ' --model opencode-go

# List models and free shortcuts.
zipia models
```

Free options:
- `--free`
- `--model free`
- `ZIPIA_MODEL=free`
- `ZIPIA_FREE=1`

Free aliases only use official OpenCode and OpenCode Go providers. Custom providers such as anonrouter are never selected by default, `--free`, or the `opencode` aliases. You can still use any configured provider explicitly with `--model provider/model`.

If a free model hits a quota or training restriction, Zipia moves to the next free model right away and remembers the last working one.

## Wordlists: SecLists and any custom list

SecLists is detected automatically at `/usr/share/seclists` and enabled by default when present.

```bash
# Use SecLists samples related to the target and framework.
zipia -u 'http://target.local/search?q=FUZZ' --seclists-count 24

# Pick SecLists categories.
zipia -u 'http://target.local/FUZZ' --seclists-category sqli,xss,lfi,api,discovery

# Use any wordlist file, glob, or directory.
zipia -u 'http://target.local/FUZZ' -w /path/to/wordlist.txt
zipia -u 'http://target.local/FUZZ' -w '/path/to/lists/*.txt' --wordlist-limit 200

# Disable SecLists.
zipia -u 'http://target.local/FUZZ' --no-seclists -w /path/to/only-this.txt
```

## OWASP and API deep scans

```bash
zipia -u 'http://target.local/FUZZ' -owasp          # OWASP Top 10 2025
zipia -u 'http://target.local/FUZZ' -apisec         # OWASP API Security Top 10 2023
zipia -u 'http://target.local/FUZZ' -webapi         # both
zipia -u 'http://target.local/FUZZ' -owasp-a05      # one OWASP category
zipia -u 'http://target.local/FUZZ' -apisec-api1    # one API category
zipia -u 'http://target.local/FUZZ' --owasp-cat A01,A05 --apisec-cat API1,API7
```

The report includes a coverage table for each selected category.

## SSRF with interactsh

```bash
zipia fuzz -u 'http://target.local/fetch?url=FUZZ' \
  --ssrf --oast interactsh --oast-timeout 15 --oast-probes 4
```

API7 scans enable SSRF OAST testing automatically. A callback must match the probe nonce before an SSRF finding is reported. If no callback arrives, the report records an unconfirmed observation and does not claim SSRF.

## Custom AI provider

```bash
# Any OpenCode configured provider and model.
zipia -u 'http://target.local/FUZZ' --model provider/model

# Any OpenAI compatible endpoint.
zipia -u 'http://target.local/FUZZ' \
  --api-base https://api.example.com/v1 \
  --llm-api-key "$API_KEY" \
  --api-model my-model
```

Environment variables: `ZIPIA_API_BASE`, `ZIPIA_API_KEY`, `ZIPIA_API_MODEL`.

## Output folders

```text
runs/<timestamp>/
  report.md, report.json, report.html, report.pdf
  graph.html     live interactive exploration graph (updates while Zipia runs)
  graph.json     live graph data polled by graph.html
  auth/          session state and public identity summary
  plans/         payload plans and fast input files
  raw/           raw ffuf output and logs
  hits/          enriched responses and observations
  brain/         model analyses and token usage
  authz/         identity matrix and comparisons
  findings/      confirmed findings and leads
  oast/          interactsh SSRF results when used
```

Confirmed findings are separated from leads and observations. Duplicate root causes are merged with `occurrences`.

## Troubleshooting

```bash
zipia doctor
```

Common missing tools:

```bash
sudo apt-get update && sudo apt-get install -y ffuf seclists
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
```

If `opencode` is missing, install OpenCode or use `--api-base`, `--llm-api-key`, and `--api-model`.

## Benchmark and validation

- Validation matrix and evaluator driven fixes: [`VALIDATION.md`](VALIDATION.md)
- [Open the benchmark dashboard][benchmark-link]
  - Change the link in one place: edit the `[benchmark-link]` reference at the top of this README.
  - Or change the generated dashboard link with `python3 benchmark/build_dashboard.py --benchmark-link URL`, `ZIPIA_BENCHMARK_LINK=URL`, or `benchmark/config.json`.
  - Quick preview: [![Benchmark dashboard preview](assets/dashboard-preview.png)][benchmark-link]
- Reproduce the benchmark against local OWASP Juice Shop:

```bash
python3 benchmark/bench.py --version v6
python3 benchmark/build_dashboard.py
```

The dashboard keeps the v0-v5 baseline series and adds v6 mapping, coverage, pairwise-probe and chain-depth metrics for new v6 runs. Benchmark code, Juice Shop scripts, and the local lab are separate from the executable. They are not bundled into `dist/zipia`.

## Safety

Use Zipia only on systems you own or are explicitly authorized to test. Do not run destructive or denial of service payloads. Review automated findings before submitting a report.

No API keys, OpenCode config, or session data are stored in this repository. `.gitignore` excludes `.env`, `opencode.json`, `auth_state.json`, local runs, and benchmark run artifacts.

## Project layout

```text
zipia.py              main CLI and orchestration (installed as `zipia`)
zipia_mapping.py      map-first endpoint/parameter discovery, risk tags and reusable surface map
zipia_brain.py        AI model client, free model failover, retries
zipia_auth.py         login, registration and identity helpers
zipia_frameworks.py   OWASP and API Security scan profiles
zipia_wordlists.py    SecLists detection and wordlist sampling
zipia_discovery.py    discovery and verification helpers
zipia_input.py        fallback ffuf input provider
build_single.py       single executable builder
install.sh              one command installer
benchmark/              benchmark harness, configurable dashboard link and dashboard
lab/                    local test lab
assets/                 README banner and dashboard preview
```
