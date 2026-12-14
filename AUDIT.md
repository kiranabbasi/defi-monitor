# DeFi Exploit Monitor — engineering audit

## Scope and evidence
Static review of dashboard, monitoring, storage, rules, trace handling, configuration, CLI and saved lab results. This upgrade retains Streamlit and SQLite. No live RPC or independent attack corpus was supplied. The included lab results are prior author-generated evidence, not new execution.

## Changes delivered
- Midnight navy/teal design, adaptive KPI grids, wrapped long identifiers, horizontally scrollable tables, mobile stacked columns, larger touch targets, keyboard focus and reduced motion.
- Clear headings and intent for all four pages; no-alert state no longer implies safety; scores explained as severity rather than probability.
- Manual/10s/30s refresh; investigation refresh suspended to avoid disrupting triage. Mode badges for new demo/live/replay databases; old datasets marked unverified. Dashboard warns when its latest-2,000-record limit applies.
- Confirmed incidents stay in the active overview until resolved; orphaned incident controls disabled; stale failing heartbeat shown as stalled; zero head handled correctly.
- ETH displayed in ETH, unknown token decimals explicitly in raw units. CSV formula injection guard. Database connections closed after rendering and status writes.
- Rolling history fetch includes protocol-specific windows; failed block clears pending notification marks. Failed webhook delivery is not marked notified and produces a monitoring event. This is visibility, not guaranteed delivery or automatic retry.
- Demo requires a fresh database; local lab URL check uses parsed hostname in CLI. Keep live, replay and demo in separate databases.

## Critical remaining work and real-world acceptance criteria
| Priority | Area | Gap | Acceptance criterion |
|---|---|---|---|
| P0 | Monitoring | Only mined blocks; RPC tracing all transactions is expensive; heartbeat can stall during catch-up | Measure p50/p95 detection delay, throughput, head lag, RPC outages, and recovery against a real node; disclose post-transaction scope |
| P0 | Notifications | Synchronous webhooks block processing; partial delivery and crash windows; no durable retry | Transactional outbox, per-target delivery state, retry backoff, dead-letter queue and idempotency tests |
| P0 | Pause | Score alone is not safe authorization; dry-run is default | Independent guardian checks, authorization and human approval, audit logs, testnet exercises |
| P0 | Database identity | Switching chain/config or replay on same database can contaminate evidence | Persist chain ID and config fingerprint, reject mismatches; explicit replay ranges and provenance |
| P0 | Detection validation | Same authors designed lab attacks and rules | Independent labeled historical attacks and matched benign traffic, chronological splits, per-rule precision/recall and confidence intervals |
| P1 | R1 | V2 price sources and callback-based flash loans only | Cover additional oracle architectures and test benign arbitrage and non-flash manipulation |
| P1 | R2 | Reentry plus loss is heuristic | Validate against benign callbacks and cross-function/cross-contract reentry |
| P1 | R3 | Trusted executor suppression can hide compromised authorities | Monitor authority and proxy changes with contextual governance verification |
| P1 | R4/R5 | Legitimate exits, incomplete balances, window overlap | Calibrate by protocol; test migrations, rebasing tokens, fee-on-transfer tokens and sustained drains |
| P1 | Coverage | No bad debt, unbacked mint or depeg detection | Add independent accounting and oracle invariants with real protocol fixtures |
| P1 | Investigation | Transfer graph is not proof of provenance; truncation and unknown decimals | Verified token metadata, per-token chronological paths, transaction explorer links, evidence export |
| P1 | Analyst workflow | Status overwrites verdict; no analyst identity or notes | Separate verdict from lifecycle, append-only review history, RBAC, resolution notes |
| P1 | ML | Normal training inferred from rule outputs; contamination likely | Curated training set, holdout evaluation, drift and model-version tracking |
| P1 | UI | CSS responsive changes not browser-tested | Test 320/375/768/1024/1440 px, zoom 200%, long hashes, empty/error states, keyboard and contrast; no page overflow |
| P2 | Storage | SQLite scaling, unbounded samples, per-transaction history scans | Index and benchmark queries, retention and backup, WAL or dedicated DB after concurrency testing |

## Saved lab results (not rerun)
Four attack cases detected in chronological lab execution; one of four normal cases triggered a false alarm (whale exit). Single-transaction replay: TP 3, FP 1, FN 1, TN 3; precision 75%, recall 75%, FPR 25%. Saved median latency 0.824 seconds is local-chain evidence only. The sample is too small to generalise.

## Verification and limits
Python compileall passed for modified application modules. Original pytest collection failed because eth_abi and eth_utils are absent; dependency installation failed due to DNS/network restrictions. Browser and live RPC tests were not performed. Original stored databases and old static HTML report remain historical reference artifacts; the redesign applies to dashboard.py, not report.html. The changes are an implementation candidate, not a production-ready release.

Run locally with Python 3.12 in a fresh environment: pip install -r requirements.txt; python -m pytest -q; python -m exploitmon --db demo.db demo; python -m streamlit run dashboard.py -- demo.db. Use a fresh filename if demo.db already exists. For live monitoring follow README using a different database. Do not enable live-pause without independent safeguards.
