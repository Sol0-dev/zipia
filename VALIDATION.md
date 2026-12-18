# Zipia Validation & Capability Matrix (v2.5.0 / v6)

Validated in December 2026 against current web/API security testing references and an OWASP Juice Shop v20.5.0 local benchmark. The benchmark table below covers v0-v5; v6 adds the map-first, relationship-driven discovery layer and records mapping coverage, map completeness, pairwise probing, chain depth and time-to-map metrics. v5 builds on v4 detection optimization with anomaly-escalated two-tier reasoning, feedback-guided mutation, known-corpus novelty scoring plus a 25% exploration budget, a stateful session graph and verification oracles beyond SSRF (timing / DOM-XSS / optional race & second-order). Beginner usage stays one command: all new layers are automatic by default, `-prompt "..."` gives custom follow/avoid direction, and `zipia examples` prints a short guided list.

## Reference sources checked

| Source | What was used to validate zipia |
| --- | --- |
| **OWASP WSTG v4.2 (stable) / v5.0 (dev)** - https://github.com/OWASP/wstg | 12 test categories reviewed: injection/input validation, authentication, authorization, session, error handling, configuration, API testing. Findings map to WSTG-v42 IDs (including CONF-07 for exposed listings/keys/secrets). |
| **OWASP Top 10 2025** - https://owasp.org/Top10/2025/ | Category coverage checked: A01 Broken Access Control, A02 Security Misconfiguration, A05 Injection, A07 Authentication Failures, A10 Mishandling Exceptional Conditions; out-of-scope categories are explicit below. |
| **OWASP API Security Top 10 2023** - https://github.com/OWASP/API-Security | Checked API1 BOLA, API2 Broken Authentication, API3 BOPLA, API5 BFLA, API7 SSRF, API8 Misconfiguration. Non-destructive policy excludes load/rate tests. |
| **OWASP API Security Testing Framework v2.0.2** - https://github.com/OWASP/www-project-api-security-testing-framework | Compared against its 16 test cases; adopted cross-user same-URL BOLA evidence, fixed-URL two-identity check, deterministic evidence and false-positive guards (soft-404, body-level failures, evidence-only findings). |
| **OWASP Hunting 1.0.4 (65 categories)** - https://github.com/OWASP/OWASP-Hunting | Payload taxonomy and canary coverage aligned across injection, access control, auth, server-side and config/design classes. |
| **PayloadsAllTheThings** - https://github.com/swisskyrepo/PayloadsAllTheThings | Category breadth checked: SSTI, SQLi/NoSQL, XSS, LFI/traversal, command injection, SSRF, XXE, JWT, OAuth, prototype pollution, mass assignment, CRLF, type juggling, CORS, race, GraphQL, WebSockets, LLM prompt injection. |
| **PayloadBase (OWASP Top 10:2025, CWE-mapped)** - https://github.com/ayodyadsr/PayloadBase | CWE/finding reference mappings and payload classes cross-checked, including IDOR, mass assignment, path traversal, API security, request smuggling, cache deception, exception handling. |
| Modern authz scanners (authdiff, aura, AuthProbe, ApiHunter, LedgerProbe, bolascan, OWASP OFFAT) | Adopted differential identity evidence, dynamic noise normalization, owner-data confirmation and deterministic BOLA oracle. |

## Capability validation matrix

Legend: **Native** = deterministic implementation in `zipia`; **AI-guided** = model generates payloads/analysis with canary/deterministic support; **Passive** = observed in baseline/report without active exploit; **Not covered** = intentionally out of scope / separate tool needed.

| Area / OWASP mapping | zipia implementation | Status |
| --- | --- | --- |
| SQL injection / NoSQL auth bypass (WSTG-v42-INPV-05, Top10 A05, CWE-89/943) | AI-generated quote/tautology/UNION/operator payloads; deterministic SQL error and data-diff detection; Juice Shop benchmark true positives with zero FP | **Native + AI-guided** |
| SSTI (WSTG-v42-INPV-18, CWE-1336) | Arithmetic canary evaluation (`{{7*7}}`-style → expected product) + AI follow-up confirmations; verified in local lab | **Native + AI-guided** |
| XSS / HTML injection (WSTG-v42-INPV-01/02, CWE-79) | Unescaped marker reflection canary (`<script`, `onerror=`, `<svg`, etc.) + AI payloads; verified in local lab | **Native + AI-guided** |
| LFI / path traversal (WSTG-v42-ATHZ-01, CWE-22) | Traversal payloads + `/etc/passwd`/win.ini content canary; verified in local lab | **Native + AI-guided** |
| Command injection (WSTG-v42-INPV-12, CWE-78) | Shell separator/substitution payloads + `uid=`/`gid=` canary | **AI-guided + canary** |
| SSRF (WSTG-v42-INPV-19, API7:2023, CWE-918) | URL-parser/internal-target payloads + cloud metadata marker detection; optional/API7-auto interactsh OAST phase (`--ssrf`, `--oast interactsh`, `--oast-timeout`, `--oast-probes`, `--oast-server`, `--oast-token`) with unique-nonce callback correlation, `oast/oast_results.json`, redacted logs; **no callback = no SSRF claim** | **Native (OAST) + AI-guided + canary** |
| Directory listing exposure (WSTG-v42-CONF-07, API8:2023, Top10 A02, CWE-548/200) | Deterministic `directory_listing_detected` signal (HTML index listing with directory links, SPA-shell guarded, baseline-like suppressed) → medium `directory_listing` finding promoted without LLM | **Native** |
| Private key / sensitive credential exposure (WSTG-v42-CONF-07, API8:2023, Top10 A02/A05, CWE-538/200) | Deterministic `private_key_material` and `sensitive_credential_material` signals (PEM/OpenSSH/PGP/PuTTY markers; explicit env/JSON secret assignments, `.env` lines; normal `"token"` fields ignored) → high `sensitive_data_exposure` finding; key bytes and secret values redacted, marker-only evidence | **Native** |
| XXE / CRLF / open redirect / prototype pollution / type juggling | Included in AI payload taxonomy; CRLF header marker and open-redirect Location canaries | **AI-guided + partial canary** |
| Broken Object Level Authorization / IDOR / BOLA (WSTG-v42-ATHZ-04, API1:2023, CWE-639) | Multi-identity ffuf comparisons (primary/secondary/anonymous), deterministic owner-marker confirmation, fixed-URL same-resource check (`--authz-url`), dedupe with model findings; dual raw bearer/cookie identities (`--user1-bearer`/`--user2-bearer`, `--user1-cookie`/`--user2-cookie`, `@file`/`env:`/`$VAR`), `identity_matrix.json`, ownership-proof vs unverified cross-user wording, bounded authz follow-up execution (`--no-authz-followup` to disable) | **Native** |
| BFLA / privilege escalation (WSTG-v42-ATHZ-02, API5:2023) | AI authz payloads (role/admin values, path/method/header bypasses), multi-identity status/body comparison, authz follow-up execution | **AI-guided** |
| Broken authentication / auto auth (API2:2023, Top10 A07) | HTML login form discovery + CSRF hidden fields + cookies; JSON API login discovery + token capture; auto-registration (`--register`, `--register --user` preserves username); session refresh on 401/403; `auth -u <base>` smoke command; `--show-credentials` opt-in for generated passwords | **Native** |
| Mass assignment / BOPLA (API3:2023, CWE-915) | Body-field fuzz support (`-d ...FUZZ...`), AI privilege-field payloads, multi-identity comparisons | **AI-guided** |
| Security misconfiguration / error disclosure (WSTG-v42-CONF/ERRH, API8:2023) | Passive baseline header observations; error/stack disclosure evidence detection; no passive noise mixed into findings; report errors capped/redacted with provider NDJSON noise stripped | **Passive + AI-guided** |
| Wordlists (SecLists + arbitrary) | Auto-detects SecLists (`/usr/share/seclists` etc.), context-aware category sampling (sqli/xss/lfi/ssti/cmdi/xxe/ldap/ssrf/auth/api/discovery), bounded deterministic sampling, `-w` custom paths/globs/dirs, merged with AI payloads across rounds; v3 benchmark sampled 24 SecLists entries across 40 search payloads | **Native** |
| JWT / OAuth flows (OWASP Hunting / PayloadsAllTheThings) | Authenticated bearer token capture/use; JWT header/claim payload classes can be fuzzed via `-H 'Authorization: Bearer FUZZ'`; no built-in JWKS fetch/alg-confusion signer | **Partial / AI-guided** |
| GraphQL / gRPC / mTLS / LLM prompt injection | Can fuzz a known GraphQL HTTP endpoint body with FUZZ and AI payloads; gRPC reflection/framing, mTLS certificate validation and LLM-specific harness are not built in | **Not covered natively** |
| Rate limiting / ReDoS / DoS (API4/API6:2023) | Intentionally excluded from default payloads to remain non-destructive | **Not covered by design** |
| Supply chain / inventory management (Top10 A03/A09, API9:2023) | Out of scope for a request fuzzing agent; single target only (same-origin API docs/inventory probe remains available in API9/API8 deep scans) | **Not covered** |
| Business logic / race conditions | Stateful session graph records identities → resources → probes → outcomes; model can propose non-destructive business-logic probes; optional `--race-oracle` sends concurrent requests and compares normalized response states for divergence (conservative lead-only confirmation) | **Partial + optional oracle** |
| Feedback-guided mutation / filter evasion | Structured response-diff feedback (`filter_behavior`: rejected/encoded/stripped/reflected/error_echo/timing) feeds next-round payloads; deterministic mutations are generated from observed behavior with `parent_payload`/`mutation_reason` lineage | **Native + AI-guided** |
| Novelty scoring / exploration budget | Hashed char-trigram embedding distance against known corpus (built-ins + local SecLists/PayloadsAllTheThings) + structural syntax features; default 25% high-novelty exploration budget per round; query-value SecLists samples rank syntax-bearing entries and prune low-signal plain words; per-payload scores and budget compliance recorded in `report.json` | **Native** |
| Blind SQLi timing oracle | Multi-sample statistical timing check (baseline vs payload medians, minimum margin, threshold); promotes a finding only on confirmed delta; synthetic confirmation probe runs when SQL error evidence exists without a model-proposed timing payload | **Native oracle** |
| XSS execution oracle | DOM/static active-context verification for unescaped reflections; optional `--browser-oracle` headless Playwright/Chromium dialog/DOM check (gracefully reports `unavailable` if Playwright is absent) | **Native + optional browser** |
| Second-order / delayed observation | Optional `--second-order-url` with `--second-order-marker` / `--second-order-delay` re-fetches follow-up endpoints and records marker evidence in `oracles/oracles_results.json` | **Optional oracle** |
| Stateful session graph / chaining | `hits/state_graph.json` captures endpoint, parameter, identity, response, resource, observation, finding nodes and fixed-URL/adaptive-round sequences; summary exposed in report/chaining | **Native** |
| Custom AI instruction | `-prompt "..."` / `--prompt` passes follow/avoid instructions into payload generation, analysis and authz prompts; recorded in report overview and `report.json` | **Native** |
| Beginner UX / examples | Default `--help` shows only 5 copy/paste starter examples + "Good to know"; `zipia examples` prints grouped start-here → advanced commands; all depth features default ON | **Native** |

## v6 validation updates (map-first, relationship-driven discovery)

- **Automatic map-first phase (ON by default)**: every normal run maps first before testing or fuzzing. Discovery probes OpenAPI/Swagger documents before crawling, then same-origin links/forms, JS bundle route extraction, robots/sitemap and bounded GET confirmation. The surface map explicitly inventories `urls`, `endpoints`, `url_parameters`, flat `parameters` (query/path/form/JSON/header/cookie) and `custom_headers` (custom request headers from seed/auth/OpenAPI plus custom response headers, with sensitive samples redacted). `--no-map` restores seed-only behavior.
- **Risk ranking before fuzzing**: mapped endpoints/parameters receive deterministic tags (`bola-candidate`, `ssrf-candidate`, `lfi-candidate`, `injection-candidate`, `sqli-candidate`, `xss-candidate`, `state-changing`, `admin-surface`, `auth-surface`, `error-anomaly`) and a 0-100 risk score used to order fuzz targets.
- **Surface map intake for the AI brain**: the recon map is written automatically to `hits/surface_map.json` with URLs, endpoints, URL parameters, all parameters, custom headers, risk tags, relationship hypotheses and a bounded pairwise test plan. Before planning payloads, the AI receives a compact `recon_intake` plus mapped target list so it knows what to cover, then fuzzes deeper. `hits/endpoint_map.json` remains for compatibility.
- **State graph integration**: mapped endpoints/parameters are seeded as nodes/edges in the existing `state_graph.json`; relationship edges are explicitly marked `verified: false` until exercised. Cross-endpoint chain depth is computed from verified sequences only.
- **Bounded multi-parameter testing**: risk/dependency-guided pairwise probes (`--pairwise-max`, default 6; `--no-pairwise`) vary two parameters together on the same endpoint and merge results into the normal enrichment/analysis path instead of an exhaustive Cartesian product.
- **New report metrics**: `endpoint_coverage`, `testable_endpoint_coverage`, `parameter_coverage`, `map_completeness`, `cross_endpoint_chain_depth`, `multi_parameter_findings`, `time_to_map_seconds` and `pairwise_seconds` under `report.mapping`, `report.coverage`, `report.chaining` and `report.surface_map`.
- **Live exploration graph**: Zipia starts a localhost-only live graph server at run start and serves `graph.html` + `graph.json`. The graph updates after mapping, pairwise probes, every round and final evidence, and is saved as a final snapshot in the run folder. The UI has an app shell layout, node type filters, search, hover edge labels, pan/zoom, fit control, minimap navigation, a details inspector, keyboard shortcuts (`F` fit, `Esc` close) and light/dark color schemes.
- **Benchmark metadata**: `benchmark/bench.py` exposes a `v6` version entry and carries mapping metadata/capabilities in discovery results while keeping the existing scorecard dimensions unchanged.
- **Validation performed**: `python3 zipia.py --self-test`, `python3 dist/zipia --self-test`, full compilation of all modules, automatic mapping and AI recon-intake inside a full v6 fuzz run against `lab/vuln_lab.py`, and a full v6 run against the local lab (7/7 mapped parameters covered, 1.0 endpoint/parameter coverage, 3 bounded pairwise probes executed, `surface_map.json` emitted automatically).

## v5 validation updates (adaptive depth & discovery)

- **Two-tier reasoning**: default cheap pass on the pinned `deepseek-v4.1-flash#low`; deep escalation (same pinned model, standard reasoning effort) only when `assess_anomalies` finds focused unexplained anomalies (filter/reflection/timing/partial error/signals) and the cheap pass produced no new confirmation. Per-call tier/tokens and escalation decisions are recorded in `brain/usage.json` + `report.json`.
- **Feedback-guided mutation**: every round extracts structured feedback (`hits/feedback_round*.json`); next-round analysis receives bounded feedback and deterministic filter-evasion/signal-confirmation mutations are merged with model proposals with parent lineage (`mutation_loop.lineage`).
- **Novelty + exploration budget**: `zipia_discovery.NoveltyScorer` scores every planned payload against ~5,000 known corpus entries (built-in classics + local SecLists; PayloadsAllTheThings if present) using a hashed 256-dim char-trigram cosine distance plus structural features; `ensure_exploration_budget` enforces ≥25% high-novelty per round. Query-value SecLists sampling uses syntax-signal ranking and per-file source categories (`seclists-sqli`, `seclists-xss`, …) while keeping SecLists as the baseline source.
- **Stateful session graph**: `build_state_graph` records identities, endpoint, response nodes/signatures, discovered resource IDs/URLs, feedback observations, findings and sequences (fixed-URL primary→secondary→anonymous probes and observe→analyze→mutate→re-execute rounds) in `hits/state_graph.json`.
- **Oracles beyond SSRF**: timing oracle (3 baseline vs 3 payload samples, median delta and minimum margin), DOM/static XSS context oracle + optional headless browser check, optional race/state oracle, optional second-order delayed observation. Only confirmed oracle results promote findings/leads; all checks persist in `oracles/oracles_results.json` and the report `## Deep Discovery` section.
- **Precision fixes while adding depth**: model negative results ("Anonymous access properly denied") are never findings; prototype-pollution findings require explicit observable pollution/differential evidence (moves query-parser-only claims to leads); deterministic SQLi vs verbose SQL error root causes remain separate.
- **Resilience**: JSON parse failures retry once with a strict JSON nudge; if the model still fails, deterministic payload/analysis fallbacks keep the scan running (recorded as report `warnings`, not fatal `errors`).
- **Beginner UX**: `zipia examples`, short starter epilog in `--help`, `-prompt "..."` for follow/avoid instructions, all new layers automatic by default.

## Agent evidence gate, PoC, graph-edge dedup and passive discovery

- **Evidence gate**: `FindingsStore.add_finding` accepts a finding only when at least one evidence entry contains a valid request (`method`+`http(s)` URL) and response (`status > 0`) marked verified. Other claims go to `findings/leads.json` (`lN` ids) and `report["leads"]`; `bind_evidence` rejects incomplete snapshots and never marks a finding verified; `mark_verification` requires complete bound proof.
- **Reproducible PoC**: each accepted finding carries `poc` with `curl`, `http_request`, expected status/markers, steps and credential-redaction note; the PoC is generated before the worker completes the intent and is rendered in `report.md` and the live Findings tab.
- **Edge-backed dedup**: `ExplorationGraph.check_duplicate_intent` uses canonical `direction|method|host+path+params` keys to reject reworded re-exploration of completed intents (`duplicate_explored_intent`), while continuous deep-probe intents stay exempt. `find_related_finding` follows `derived_from`/`proves`/`yields` edges; `add_finding` dedups by `finding_id` and links the new intent to the existing node instead of creating duplicates.
- **Passive response-analysis layer** (`agent/passive.py`): runs on every response and persists custom headers, new endpoints/API routes, parameters, cookies/JWT claims, hashed secrets (prefix + entropy detection; raw secrets never stored or exported) and SSRF probe nodes (`oob_confirmed` is the only confirmed confidence) on the asset graph. Worker queue rules auto-dispatch new endpoint → `map`, new parameter → `fuzz`, JWT role cookie → `authz`; secrets remain flag-only.

## v2.2.0 validation updates (fixers 1-5)

- **Evidence-gated findings, leads and observations**: speculative model claims (low confidence, `possible`/`likely` wording, unproven prototype pollution) are separated into `findings/leads.json` and shown as **Unconfirmed leads** (not counted as findings). Anomalous observations live in `hits/observations.json`; report counts use canonical deduped lists.
- **Root-cause dedupe with occurrences**: `merge_findings` merges same-family findings and stores repeat payloads/identities in `occurrences`; directory-listing/sensitive-data/access-control families also separate distinct endpoints.
- **Static OWASP/CWE mappings**: model-supplied references are ignored; `derive_owasp_refs` maps categories/titles locally, including directory listing (WSTG-v42-CONF-07, API8:2023, Top10 A02, CWE-548/200), private key and sensitive credential material (WSTG-v42-CONF-07, API8:2023, Top10 A02/A05, CWE-538/200).
- **Brain reliability / telemetry**: retry/backoff via `--model-retries` (default 3), full token accounting (input/output/reasoning/cache + attempts/successful/failed/retries), `--dry-run` writes telemetry without executing ffuf, context budget guard remains `MAX_PROMPT_CHARS=30000`.
- **Truthful exit codes / CLI fixes**: unreachable target/baseline failure exits `3`; model/phase errors or requested auth not authenticated exit `4`; usage/preflight/identity validation exits `2`; `auth -u <base>` accepts a base URL; `-v` works; explicit `--rounds` overrides deep-mode/try-harder expansion; `--register --user` preserves supplied username; `--show-credentials` controls generated-password output.
- **Dual-identity authz**: `--user1-bearer`/`--user2-bearer`, `--user1-cookie`/`--user2-cookie` (plus aliases) accept literal, `@file`, `env:VAR`, `$VAR`; outputs `authz/identity_matrix.json`; ownership claims downgraded to "cross-user accessible" unless proven; authz follow-up payloads executed up to 5 by default (`--no-authz-followup` disables).
- **SSRF OAST**: `--ssrf` / API7 auto-enable interactsh probes; statuses distinguish `completed`, `no_callbacks`, `unavailable`, `failed`, `skipped`; no finding/claim without nonce-correlated callback; `oast_results.json` + redacted logs.
- **Deterministic promotion**: directory listing, private key material and explicit credential markers are promoted from observed signals independent of the LLM; raw key/secret bytes are never included in snippets/findings; baseline-like/SPA responses are not promoted.
- **Report/output hygiene**: errors sanitized/capped (~400 chars) with bearer/cookie/password/token redaction and raw provider JSON/NDJSON line noise removed; snippets clean CSS/JS and redact secrets; framework deep-scan finding counts computed from deduped findings (one count per finding per category; mapping to multiple categories allowed).

- **Wordlists**: SecLists auto-detection + category presets (`Fuzzing/Databases/SQLi`, XSS, LFI, command-injection, XXE, LDAP, template engines, API/discovery lists) and arbitrary `-w/--wordlist`; deterministic spread sampling with caps; report `wordlists` section and capabilities `seclists_wordlists` / `custom_wordlists`; verified locally with sample lists (`/tmp/custom_wl.txt` + 4 SecLists probes) and in v3 benchmark (24 SecLists entries).
- **v3 benchmark verified**: 5 scenarios ran cleanly; search produced 1 deduplicated SQLi finding with 3 occurrences (0 FP), authz produced 2 verified BOLA/cross-user findings, auth/authz/register/silent all passed, 16/16 capabilities passed, silent stderr 0 lines, max prompt 5,139 chars (<30k budget).

### 5 independent evaluator feedback fixes

1. Evidence gating with separate leads/observations; root-cause dedupe and canonical counts.
2. Brain retry/backoff, full token accounting and dry-run telemetry.
3. CLI/exit-code truthfulness and documentation/help alignment.
4. Dual bearer/cookie user1/user2 authz, `identity_matrix.json`, honest ownership wording, authz follow-up execution.
5. Deterministic promotion with redaction + interactsh SSRF OAST + report/error/snippet hygiene.

## Deep-scan mode coverage (`-owasp`, `-apisec`, `-webapi`, individual flags)

| Flag | Framework coverage | Implementation highlights |
| --- | --- | --- |
| `-owasp` / `--owasp` | Full OWASP Top 10 2025 (`A01`-`A10`) | Category-aware payload distribution; deterministic passive header/cookie/CORS checks; sensitive field check; canaries; auto authz differential when access/auth categories selected; report coverage table with deduped finding counts. |
| `-apisec` / `--apisec` | Full OWASP API Security Top 10 2023 (`API1`-`API10`) | BOLA/BFLA multi-identity differential + fixed-URL check; auth/session checks; sensitive field exposure; non-destructive resource/business probes; SSRF/redirect canaries + interactsh OAST for API7; same-origin docs/inventory probe. |
| `-webapi` / `--webapi` | Both frameworks | Runs the combined deep scan with all 20 categories. |
| `-owasp-a01` … `-owasp-a10` | Single OWASP Top 10 2025 category | Targeted deep prompt + category checks/findings mapping. |
| `-apisec-api1` … `-apisec-api10` | Single API Security Top 10 2023 category | Targeted deep prompt + category checks/findings mapping. |
| `--owasp-cat A01,A05` / `--apisec-cat API1,API7` | Any subset | Multi-category deep scan. |

Individual category verification run: `-apisec-api1` on the local Juice Shop basket endpoint covered `API1` and produced the deterministic BOLA/IDOR finding (critical); dry-run `-owasp-a05` produced SQLi/SSTI/LFI payloads tagged `A05-*`; passive checks on Juice Shop reported missing CSP, wildcard CORS and exposed `/api-docs` inventory in `A02`/`API8`/`API9`.

## Benchmark validation (OWASP Juice Shop v20.5.0, v0-v5)

Scenarios: `search` (`/rest/products/search?q=FUZZ`, 2 rounds × 8 AI payloads + auto SecLists samples), `auth` (JSON API login), `authz` (`/rest/basket/FUZZ` + fixed `/rest/basket/1` with admin/secondary/anonymous identities), `register` (auto-create two accounts), `silent` (dry-run with `--silent`, requires 0 stderr lines).

Artifacts are in `benchmark/runs/v0|v1|v2|v3|v4|v5/`; the dashboard includes all versions, the 12-dimension matrix and the v5 Deep Discovery panel. Note: 12-dimension overall scores are relative-normalized against the best version in the matrix, so older versions' overall scores shift slightly when a new fastest/cheapest version is added; raw metrics below are display-rounded.

**v5 (adaptive depth & discovery) raw results - 2026-12-17:** search 2 TP / 0 FP; noise 97.0; creativity 98.5 (18 categories, weird ratio 0.95); coverage 100; 7,181 tokens total (180/payload, 3,590/TP); wall 42.65 s; 2.81 TP/min; 16/16 core capabilities; 4/4 deep-discovery capabilities; novelty mean 0.522, high-novelty ratio 0.525 (25% budget met); 3 feedback items, 1 feedback-guided round, 1 deterministic + 7 analysis-derived mutations executed; 0 reasoning escalations (3 cheap calls, auto policy); state graph 32 nodes / 33 edges / 1 sequence; timing oracle checked 1 / confirmed 0 (correctly gated); authz differential true with 1 TP / 0 FP BOLA finding; auto-login/register/silent all pass; max prompt 3,911 chars (<30,000). Report formats md/json/html/csv/txt/pdf verified on the v5 report (PDF readable by pypdf).

| Metric | v0 Baseline | v1 Efficiency & Auth | v2 Signal, Speed & UX | v3 Evidence/OAST/Wordlists |
| --- | ---: | ---: | ---: | ---: |
| Overall score (12 dimensions) | 39.7 | 75.9 | 91.4 | **88.0** |
| Wall time | 329.6 s | 113.3 s | 61.6 s | 65.8 s |
| Brain call time | 86.3 s (plus timed-out call) | 111.0 s | 59.2 s | 60.35 s |
| ffuf time | - | 1.08 s | 0.83 s | 2.19 s |
| Total tokens | 27,614 | 14,972 | 7,699 | 10,106 |
| Input / output / reasoning tokens | 16,842 / 1,656 / 9,116 | 6,655 / 1,855 / 6,462 | 3,652 / 1,956 / 2,091 | 5,796 / 1,659 / 2,651 |
| Tokens per payload | 1,726 | 936 | 481 | **253** |
| Tokens per true positive | 13,807 | 4,991 | 2,566 | 10,106 |
| True positives / false positives (search) | 2 / 0 | 3 / 1 | 3 / 0 | **1 (deduped, 3 occurrences) / 0** |
| Candidate hit rate sent to brain | 1.000 | 0.562 | 0.188 | **0.125** |
| Noise control score | 40.0 | 67.5 | 92.5 | **95.0** |
| Categories / unique techniques / weird ratio | 7 / 16 / 1.0 | 8 / 16 / 1.0 | 9 / 16 / 0.938 | 9 / 35 / 0.8 |
| Creativity score | 88.0 | 92.0 | 94.1 | 90.0 |
| Coverage score | 46.5 | 92.0 | 96.0 | **96.0** |
| Chaining (linked rounds / complete) | yes / no (timeout) | yes / yes | yes / yes | **yes / yes** |
| Works as supposed | 50.0 | 100.0 | 100.0 | **100.0** |
| Silent mode (stderr lines) | not supported (16 lines) | 0 lines | 0 lines | **0 lines** |
| Reporting quality | 50.0 | 98.0 | 100.0 | **100.0** |
| Auto login / auto register | no / no | yes / yes | yes / yes | **yes / yes** |
| Authz differential / fixed-URL BOLA | no / no | yes / yes | yes / yes | **yes / yes (2 verified findings)** |
| SecLists entries / custom wordlists | 0 / 0 | 0 / 0 | 0 / 0 | **24 / 0** (custom loader tested separately) |
| Payloads tested / throughput | 16 / 0.05/s | 16 / 0.14/s | 16 / 0.26/s | **40 / 0.61/s** |
| True positives / minute | 0.36 | 1.59 | 2.92 | 0.91 |
| Capabilities passed | 4 / 13 | 13 / 13 | 13 / 13 | **16 / 16** |
| Max prompt chars observed | n/a (no budget) | 7,831 | 3,580 | 5,139 (budget 30,000) |
| Context overflow | unguarded | no | no | **no** |

Notes: v3 dedupes the SQLi root cause into 1 finding with 3 occurrences (v0-v2 counts included duplicate/info findings), and auto-adds 24 SecLists probes, so tokens-per-true-positive and TP/min are not directly comparable; token cost per payload improved to 253 (from 481), noise control to 95.0, payloads/run to 40, throughput to 0.61/s, and capabilities to 16/16 (including SecLists, custom wordlists and SSRF OAST).

## Automated tests run (v2.2.0 code changes)

- `python3 -m py_compile zipia.py zipia_auth.py zipia_brain.py zipia_frameworks.py zipia_wordlists.py zipia_discovery.py zipia_input.py` - all modules compile.
- `./zipia.py --self-test` - covers canary gating, merge/dedupe/occurrences, static OWASP/CWE mapping, credential fingerprint/redaction, ownership-claim sanitization, directory-listing/private-key/sensitive-credential detection + deterministic promotion, baseline SPA non-promotion, normal `"token"` API non-flagging, snippet CSS/secret redaction, error sanitization and observed-hit dedupe.
- Wordlist tests: SecLists auto-detection/category sampling and custom `-w` list integration verified with mock model + local Juice Shop; dry-run and report wordlists summary verified.
- Local lab (`lab/vuln_lab.py`): CSRF + cookie login, auto-registration, SSTI `{{7*7}}` → 49, SQL error, unescaped SVG XSS, LFI fake `/etc/passwd`, and IDOR notes endpoint (historical validation).
- Juice Shop benchmark (`benchmark/bench.py`): 5 scenarios × 6 versions (v0-v5), artifacts under `benchmark/runs/v0|v1|v2|v3|v4|v5/`, v5 complete with 16/16 core capabilities and 4/4 deep-discovery capabilities.
- v5 self-tests add novelty scoring + exploration budget, anomaly assessment + two-tier escalation decisions, response-diff feedback + deterministic mutations, state graph construction, timing/DOM-XSS/race/second-order oracles, and negative/prototype-pollution finding gating.
- Report export smoke test: v5 report.json rendered to md/json/html/csv/txt/pdf; CSV has one row per confirmed vulnerability; HTML has one card per finding; PDF is valid `%PDF-1.4` and readable by pypdf (1+ pages).
- Dashboard: `benchmark/dashboard.html` (and `benchmark.html`) - regenerated for v0-v5 with scorecard, raw metrics, deep-discovery metrics/capabilities and upgrade timeline.

## ZIPIA v7 consolidated update (six improvements + full-stack live workspace)

- **Shared persistent state layer (`zipia_state.py`)**: atomic JSON writes (unique temp + fsync + replace + advisory file lock), cross-process read-modify-write safety for task checkpoints, and five canonical artifacts in `<output>/state/`: `testability.json`, `coverage_ledger.json`, `outcome_ledger.json`, `novelty_cache.json`, and `task_state.json`. Supports legacy backfill (`testability_ledger.json`, `findings/outcome_feedback.json`, `brain/decision_cache.json`) and interrupted/stale task recovery. Override state location with `ZIPIA_V7_STATE_DIR`.
- **Test-selection engine**: `TestabilityDecision` now carries deterministic `score`, `reasons`, `codes`, parameter/risk classification, oracle applicability, observability and historical feedback; deferred candidates are automatically re-evaluated by the planner/engine with persistent skip reasons; historical outcome feedback is wired into mapping/engine decisions.
- **Deep surface discovery & exposure intelligence**: root-domain → passive subdomain inventory, subdomain → historical URL collection, current-vs-historical endpoint diff, lexer-backed JS route extraction (comments/strings/regex decoys ignored, template-literal/base-URL support), reachable-only OpenAPI-vs-observed diff, framework fingerprints/probe paths, bounded common/framework surfaces, response metadata and state-change remaps. Sensitive-file exposure inventory is metadata-only, requires benign signatures for HTML candidates, never retains bodies/prefixes, and is wired into fuzz/task mapping through the egress-governed bounded safe probe (`ZIPIA_V7_EXPOSURE_PROBES`, default 12).
- **Coverage ledger as a first-class work queue (`zipia_coverage.py`)**: six input locations (query/path/json/form/header/cookie), required test-class matrix, headers/cookies/categories/auth contexts, coverage gaps, completion conditions, persisted gap-task dedupe and recovery. Skipped/deferred/cancelled executions no longer fabricate coverage/completion; released/rejected tasks are re-issuable rather than permanently orphaned; planner intent dedupe includes category for coverage classes.
- **Token-efficient brain**: deterministic pre-triage, relevance-ranked context, delta-only prompts, compact response fingerprints/signature grouping, structured JSON repair/validation with safe fallbacks, context-overflow summaries, adaptive reasoning budgets and persistent canonical intent/decision caching.
- **Controlled exploration & chaining scheduler**: phase-aware early breadth / middle depth / late verification, conditional novelty allocation used for exploration budget, first-class chain provenance and dedup, prerequisite bound-evidence validation, bounded filter-behavior/WAF-polyglot research planning, activity logs, and budget/provenance consumption only after planner acceptance. Discovery candidate gate enforces request budget strictly, including probe + admission.
- **Evidence intelligence (`zipia_evidence.py`)**: explicit `confirmed` / `likely` / `lead` confidence levels, independent oracle corroboration, baseline-drift demotion, root-cause-aware dedupe (access-control stays endpoint-scoped; injection classes group affected endpoints), bounded reproduction history, outcome feedback with historical precision, cheap bounded anomaly retest feedback, findings/leads separation, and task-mode integration. Baseline-like, 404/410, signal-less and payload-mismatched observed hits are rejected as confirmation evidence. `ZIPIA_V7=0` retains legacy behavior.
- **Full-stack live workspace (`zipia_web.py`)**: new lightweight stdlib-only UI/backend (no npm/CDN build) bundled into `dist/zipia`: wide navigation-rail + multi-column workspace, six views (Overview, Graph, Findings & Leads, Coverage, Activity, Evidence & State), lightweight canvas graph with pan/zoom/search/filters/inspector/minimap, SSE updates + polling fallback, dark/light themes, global search, keyboard shortcuts, offline snapshot support, and read-only v7 state APIs (`/api/overview`, `/api/state`, `/api/search`, `/api/artifact` allowlist, plus existing endpoints).
- **Validation performed**: `python3 -m pytest -q` -> **155 passed**; `python3 zipia.py --self-test` and `python3 dist/zipia --self-test` pass; single executable rebuilt with all new modules; live dry-run and task-mode local-lab runs produced all five canonical state artifacts; full mock-provider fuzz run produced `report.json` with v7 state/evidence metrics; independent adversarial audit findings were addressed and regression-probed.
