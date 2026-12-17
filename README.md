# Zipia (ffuf-ai)

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square)](https://www.python.org/)
[![ffuf engine](https://img.shields.io/badge/engine-ffuf%202.1-111827?style=flat-square)](https://github.com/ffuf/ffuf)
[![AI brain](https://img.shields.io/badge/brain-DeepSeek%20V4.1%20Flash%201214-06b6d4?style=flat-square)](https://opencode.ai/)
[![Install](https://img.shields.io/badge/install-one%20command-059669?style=flat-square)](#install-in-one-command)

[benchmark-link]: benchmark/dashboard.html

![zipia banner](assets/banner.svg)

Zipia is a smart fuzzing tool that keeps **ffuf** as the fuzzing engine and adds an AI brain on top. The brain plans payloads, reviews results across several rounds, removes noise, authenticates when needed, and tests authorization differences between accounts. It ships as one executable and is also installed as **`ffuf-ai`**.

## What it does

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

The installer checks Python 3.9+, installs missing Python packages, checks `ffuf`, `opencode`, optional `interactsh-client` and SecLists, builds one executable, installs both `zipia` and `ffuf-ai`, and runs a self test plus `zipia doctor`.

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
cp dist/zipia /usr/local/bin/ffuf-ai
chmod +x /usr/local/bin/zipia /usr/local/bin/ffuf-ai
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
```

Reports are written to `runs/<timestamp>/report.md` and `report.json`.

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
- `FFUF_AI_MODEL=free`
- `FFUF_AI_FREE=1`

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

Environment variables: `FFUF_AI_API_BASE`, `FFUF_AI_API_KEY`, `FFUF_AI_API_MODEL`.

## Output folders

```text
runs/<timestamp>/
  report.md, report.json, report.html, report.pdf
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
python3 benchmark/bench.py --version v5
python3 benchmark/build_dashboard.py
```

Benchmark code, Juice Shop scripts, and the local lab are separate from the executable. They are not bundled into `dist/zipia`.

## Safety

Use Zipia only on systems you own or are explicitly authorized to test. Do not run destructive or denial of service payloads. Review automated findings before submitting a report.

No API keys, OpenCode config, or session data are stored in this repository. `.gitignore` excludes `.env`, `opencode.json`, `auth_state.json`, local runs, and benchmark run artifacts.

## Project layout

```text
ffuf_ai.py              main CLI and orchestration
ffuf_ai_brain.py        AI model client, free model failover, retries
ffuf_ai_auth.py         login, registration and identity helpers
ffuf_ai_frameworks.py   OWASP and API Security scan profiles
ffuf_ai_wordlists.py    SecLists detection and wordlist sampling
ffuf_ai_discovery.py    discovery and verification helpers
ffuf_ai_input.py        fallback ffuf input provider
agents/ffuf-brain.md    minimal JSON only OpenCode agent
build_single.py         single executable builder
install.sh              one command installer
benchmark/              benchmark harness, configurable dashboard link and dashboard
lab/                    local test lab
assets/                 README banner and dashboard preview
```
