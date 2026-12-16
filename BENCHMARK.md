# Benchmark upgrade

The historical benchmark starts with the supplied 11-block Curve replay, not new RPC requests. The starter manifest contains three independently documented Curve exploit transactions (ETH balances only). Additional categories require reviewed victim addresses, tracked tokens and V2 oracle sources where applicable. Do not classify unlabelled transactions as benign. Use the separate lab database to demonstrate all six rule triggers, not to claim historical performance.

Commands from project root:

    python collect_benchmark.py --seed-only
    python collect_benchmark.py --limit 3
    python -m streamlit run dashboard.py -- benchmark.db

Set RPC_URL privately before the second command. Collection uses at most eight historical blocks per new case by default, with separate resumable replay databases under benchmark_windows/. `--before 300` adds more history at substantially higher RPC cost. Do not use the merged benchmark for live monitoring: flows and privileged history are intentionally isolated in the replay caches, and windows may overlap. A successful collection does not guarantee a matching protocol observation or detection. The dashboard reports missing observations. The default threshold remains 50. The stored local lab database exercises all six triggers; it is not independent real-world evidence.

Further candidate source: https://github.com/ucsb-seclab/houston (incident hashes and victim addresses; asset mapping and independent benign labels still required). Add reviewed records to the JSON manifest with unique tx, name, label (attack or normal), type, addresses, tokens, source and optional price_sources. Use identical configuration for repeated protocol names. No automatic live pause or transaction submission is enabled by this collector.

For GitHub, commit code and reviewed benchmark.db only; exclude RPC credentials and replay caches. Stop writers before copying/pushing SQLite files. 
