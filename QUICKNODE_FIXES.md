# QuickNode and dashboard repair

## Windows PowerShell (Python 3.11)
Use the existing working environment or create a new one; the ZIP excludes bundled virtual environments.
Keep RPC_URL in your environment. Never paste your endpoint into public logs.

```powershell
python -m pip install -r requirements.txt
python -m exploitmon doctor --config config.live.json
python -m exploitmon --db live_monitor.db monitor --config config.live.json --once
python -m exploitmon --db live_monitor.db monitor --config config.live.json
```

The last command stays running in terminal 1. In terminal 2, from the same directory:
```powershell
python -m streamlit run dashboard.py -- live_monitor.db
```

If the existing environment is working, installing dependencies again is unnecessary.
The doctor calls chain ID, head, full block, debug_traceBlockByHash (callTracer with logs), and parent-block balances. It verifies the actual RPC methods used by this application, not merely the endpoint's basic connectivity. Use `--block 17806772 --config config.curve.json` to check historical availability if desired. The Ethereum mainnet chain ID should be 1.

The dashboard defaults to live_monitor.db and offers a source selector. The path shown must match the monitor's database. A healthy feed can legitimately have zero alerts. Recent monitored transactions appear independently of alerts. The configured scope is one Uniswap V2 pool by default; it is not whole-chain exploit coverage. Keep separate databases for different watch configurations and chains.

## Historical checks (no RPC required)
```powershell
python -m streamlit run dashboard.py -- curve_history.db
```
The archived database has one block, two samples and one signal. The supplied historical case label matches a stored sample. This is one labelled attack, not a reliable benchmark.

## Evaluation
The default mode computes selected-database confusion counts from independently supplied transaction labels and observed sample rows. An absent transaction is excluded rather than counted as a false negative. Undefined rates are N/A. A separate optional stored lab benchmark intentionally remains fixed. The threshold slider recomputes classification from stored scores, not a detector rerun.

To attach independently established labels:
```powershell
python -m exploitmon --db curve_history.db labels --file cases_real_labels.json
```
Use JSON [{"tx":"0x...","label":"attack","name":"case name"}] or label "normal" for independently verified benign observations. Never label every non-alert as normal. The supplied lab and demo data are controlled/synthetic and not live validation.

## Verification and unresolved work
Compilation and the new database regression test passed in this environment. All nine supplied DBs were opened and their records counted; source-specific evaluation outcomes were checked. QuickNode credentials/network access and Streamlit are unavailable here, and the complete suite needs eth_utils and eth_abi. No end-to-end live feed or browser rendering was verified. The actual reason the original monitor did not write data remains undetermined pending doctor output. Historical files were retained, with evaluation metadata attached to matched cases, lab and demo. Original PDFs/static reports are unchanged.

Remaining risks: expensive full-block tracing and historical state calls, no config/chain fingerprint on existing live databases, synchronous webhook delivery/no durable retry, weak label coverage, possible duplicate sample/flow rows if process is invoked directly twice, heuristic rule false alarms, no validated ML training corpus, and limited heartbeat during a single slow RPC call. Do not enable live pause. Recorded-case imports are not complete block replays. No fabricated incidents or live data have been added.
