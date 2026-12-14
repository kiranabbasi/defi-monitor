
import json
from pathlib import Path

from exploitmon import config
from exploitmon.detector import detect
from exploitmon.store import Store

CONFIG = "config.curve.json"
DATABASE = "real_verified.db"
CASES = Path("cases_real")

cfg = config.load(CONFIG)
store = Store(DATABASE)

# Initialize dashboard metadata
store.set_meta("mode", "recorded_cases")
store.set_meta("alert_score", cfg["thresholds"]["alert_score"])
labels = []
store.set_meta("network", {
    "chain_id": 1,
    "name": "Ethereum Mainnet"
})

store.set_meta("protocols", {
    name: {
        "addresses": sorted(p["addresses"]),
        "tokens": p["tokens"]
    }
    for name, p in cfg["protocols"].items()
})

processed = 0
alerts = 0

for path in sorted(CASES.rglob("*.json")):
    with open(path, encoding="utf-8") as f:
        case = json.load(f)

    labels.append({"tx": case["tx"]["hash"], "label": case["label"], "name": case.get("type", path.stem)})
    results = detect(
        case["tx"],
        case["trace"],
        cfg,
        case["balances"],
        recent=case.get("recent"),
        block=case["block"]
    )

    for result in results:
        existing = store.q(
            "SELECT 1 FROM samples "
            "WHERE block=? AND protocol=? AND tx=?",
            result["block"],
            result["protocol"],
            result["tx"]
        )

        if not existing:
            store.save_result(result, 0.0)

        processed += 1

        if result["score"] >= cfg["thresholds"]["alert_score"]:
            alerts += 1

        print(f"Protocol: {result['protocol']}")
        print(f"Transaction: {result['tx']}")
        print(f"Block: {result['block']}")
        print(f"Score: {result['score']}")
        print(f"Severity: {result['severity']}")
        print(f"Rules: {result['rules']}")
        print("-" * 60)

# Permanently save detection results
store.db.commit()
store.set_meta("evaluation_labels", labels)

store.event(
    "replay",
    f"Offline historical analysis: "
    f"{processed} protocol results, {alerts} alerts"
)

print("\nDatabase verification:")
for table in ("samples", "alerts", "flows", "meta", "events"):
    print(f"{table}: {store.q(f'SELECT COUNT(*) FROM {table}')[0][0]}")

store.close()

print(f"\nSaved results to {DATABASE}")
