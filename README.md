# DeFi Exploit Monitor

Watches mined Ethereum (EVM) blocks for a list of protocols you choose, traces every transaction,
applies five explainable rules plus an optional anomaly model, and raises alerts.
It is a student prototype. **It has not been measured on real attacks and does not guarantee protection.**

## Quick start (no node needed)
If `pip install` or the tests fail with *"Application Control policy has blocked this file"* (SciPy, Windows),
install only `requirements.txt` (scikit-learn is in `requirements-ml.txt`, for the optional anomaly model),
or move the folder out of Downloads, e.g. to `C:\dev`.
   // either  use python version 3.12 or 3.11
   py -3.11 -m venv .venv && . .venv/bin/activate      # Windows: .\.venv\Scripts\Activate.ps1
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypasspython --version
    python --version            # Python3.11.0
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt
    python -m pytest -q
    python -m exploitmon report --out report.html     # no-Streamlit alternative: open report.html in a browser
The demo uses hand-built trace data. It checks the plumbing, not detection accuracy.

## Attack lab (real contracts, local chain only)
`exploitmon/lab/Lab.sol` holds deliberately vulnerable contracts: a reentrant vault, a lending vault that trusts
a pool's spot price (attacked with a flash loan), and a treasury with an unprotected ownership function.
With Foundry installed:

    ./run_lab.sh                       # or: anvil &  then  RPC_URL=http://127.0.0.1:8545 python -m exploitmon lab
    streamlit run dashboard.py -- lab_output/lab.db

It deploys everything to a throwaway node, runs 4 normal and 4 attack scenarios, runs the monitor on the
resulting blocks, and prints expected versus actual rules. It refuses to run against a non-local RPC_URL.
Results from the last run are in `lab_output/`. The attacks were written by the same people who wrote the rules,
so this proves the rules work on real execution traces, not that they catch unseen attacks.
To rebuild the contracts: `cd exploitmon/lab && npm i solc@0.8.26 && node build.js`.

## Project layout
    exploitmon/   trace.py features.py rules.py rolling.py detector.py monitor.py store.py rpc.py notify.py
                  anomaly.py evaluate.py cli.py synthetic.py   lab/ (contracts, runner)
    tests/        21 tests (the lab test is skipped when anvil is missing)
    dashboard.py  Streamlit UI        docs/  design report        lab_output/  last lab run

## Live monitoring
You need a JSON-RPC node that offers `debug_traceBlockByHash` with `callTracer`
(many free plans do not; check your provider).

    cp config.example.json config.json     # put in real, verified addresses
    export RPC_URL=...                     # keep API keys out of the repository
    python -m exploitmon monitor --config config.json

Optional alert targets: `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`.

### Local practice node
Start `anvil` (from Foundry), list one of its accounts as a protocol with token `ETH`,
set `RPC_URL=http://127.0.0.1:8545`, run the monitor with `--from-block 1`, then send more
than 10% of that account's balance elsewhere.

## Replaying a historical incident
Needs an **archive** node with tracing. Take the attack transaction hash from a trusted source
(DeFiHackLabs, a post-mortem, a block explorer) and list the victim's contracts and tokens in a config.

    python -m exploitmon analyze --config victim.json --tx 0x...
    python -m exploitmon record  --config victim.json --tx 0x... --label attack --type logic --out cases/attacks/x.json
    python -m exploitmon record  --config victim.json --tx 0x... --label normal --out cases/normal/y.json
    python -m exploitmon evaluate --config victim.json --cases cases

Cases from different protocols need their own config and folder.
Replay runs one transaction: multi-block context (R3, R5) is not reconstructed.

## Anomaly model
After at least 200 normal transactions per protocol are stored:

    python -m exploitmon train --out model.joblib
    python -m exploitmon monitor --config config.json --model model.joblib
Check that the training period contained no incident. Only load model files you made.

## Pause hook
Off by default (dry run). With `--live-pause`, scores of 85+ that include a real loss send a POST to
`PAUSE_WEBHOOK_URL` (bearer token `PAUSE_WEBHOOK_TOKEN`). That service must be yours, must hold the
guardian key, and should apply its own checks. The monitor holds no private key. Test on a testnet only.

## Rules
| ID | Fires when | Score |
|---|---|---|
| R1 | flash loan + pool price move + protocol reads that pool + loss | 88 |
| R2 | protocol re-entered while active + loss | 85-92 |
| R3 | privileged event (40); outflow after it (88) | 40 / 88 |
| R4 | one transaction removes 10%+ of a tracked balance | 55-90 |
| R5 | smaller losses add up to 25%+ within 5, 25 or 300 blocks | 72 |

Thresholds are starting guesses. Tune them on your own development data.

## Known gaps
- Sees mined blocks only: a single-transaction exploit is already complete when the alert fires.
- Watches only listed addresses and tokens. Missing addresses cause missed or false alerts.
- Price check covers Uniswap V2 style pools only.
- Flash loans are recognised by common callback functions only.
- Unbacked minting or bad debt without an outflow is not detected.
- Large legitimate withdrawals and migrations will alert.
- `trusted_executors` suppresses R3 for that target; a compromised multisig would be suppressed too.
- No address-age, mixer, gas or graph features.
- Single-transaction replay cannot see earlier blocks, so gradual drains and some takeover cases need the live monitor.

## Investigation platform (added)

Dashboard: `python -m streamlit run dashboard.py -- monitor.db` with sections Overview, Incidents, Investigation, Monitoring.
All figures come from the database; nothing is hard-coded. The only write the dashboard makes is changing an alert's
status (investigating, confirmed, false positive, resolved), which feeds the precision table on the Monitoring page.

| Feature | Status |
|---|---|
| Chronological replay: `python -m exploitmon replay --config c.json --from-block A --to-block B [--labels l.json]` | Implemented, tested with a fake node and the local lab; **not run against real mainnet incidents** (needs a tracing/archive node) |
| Per-protocol threshold overrides (`"thresholds"` inside a protocol in the config) | Implemented, tested |
| Fund-flow findings (concentration, caller is recipient, onward hops, split outflow) | Implemented; explains an alert, never changes its score |
| Alert de-duplication across restarts and reorgs, RPC failure and recovery events, heartbeat | Implemented, tested |
| Analyst verdicts and precision per rule | Implemented; only as good as the reviews entered |
| Anomaly model | Experimental, unchanged, optional |

Labels file for replay: `[{"tx": "0x...", "label": "attack", "name": "label"}]`. Alerts on unlabelled transactions are
reported separately for review, not counted as errors. Replay never sends notifications or pause requests.
Limits: a crash in the middle of one block can repeat that block's alerts once; the call timeline shows raw selectors
unless a name is known; non-ETH amounts in the graph are explicitly labelled raw units.

## Upgrade notes
See `AUDIT.md` for the critical review, implemented changes and acceptance criteria. Use separate fresh database files for demo, live and replay. The redesigned dashboard supports manual refresh and optional timed refresh (except in investigation). Do not expose the dashboard publicly without authentication and authorisation.
    python -m exploitmon --db demo.db demo
