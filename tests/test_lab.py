"""Runs real contracts on a local Anvil node. Skipped automatically if Anvil is not installed."""
import os, shutil, socket, subprocess, time
import pytest
from exploitmon.lab import run as lab

def find_anvil():
    for p in (os.getenv("ANVIL"), shutil.which("anvil"),
              os.path.join(os.path.dirname(__file__), "..", "..", "node_modules", "@foundry-rs", "anvil-linux-amd64", "bin", "anvil")):
        if p and os.path.exists(p):
            return p

@pytest.mark.skipif(find_anvil() is None, reason="anvil not installed")
def test_real_attacks_detected_on_local_chain(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    node = subprocess.Popen([find_anvil(), "--port", str(port), "--silent"])
    try:
        time.sleep(2)
        result = lab.run(f"http://127.0.0.1:{port}", str(tmp_path))
    finally:
        node.terminate()
    bad = [r["scenario"] for r in result["scenarios"] if not r["as_expected"]]
    assert not bad, bad
    assert result["alerts_sent"] == 5
