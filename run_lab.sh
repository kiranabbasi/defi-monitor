#!/usr/bin/env bash
# Starts a disposable local node, runs the attack lab, stops the node. Needs Foundry's anvil.
set -e
command -v anvil >/dev/null || { echo "Install Foundry first: https://getfoundry.sh"; exit 1; }
anvil --port 8545 --silent & NODE=$!
trap 'kill $NODE' EXIT
sleep 2
RPC_URL=http://127.0.0.1:8545 python -m exploitmon lab --out lab_output
echo; echo "View it: streamlit run dashboard.py -- lab_output/lab.db"
