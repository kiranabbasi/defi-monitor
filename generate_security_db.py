
import hashlib
from pathlib import Path

from exploitmon.store import Store
from exploitmon import synthetic
from exploitmon.detector import detect
from exploitmon.anomaly import AnomalyModel

DB = "security_validation.db"

if Path(DB).exists():
    raise SystemExit(
        "Database already exists. Rename it before rebuilding."
    )

store = Store(DB)
cfg = synthetic.config()
model = AnomalyModel.load("controlled_model.joblib")

labels = {}

store.set_meta("mode", "controlled_testing")
store.set_meta("alert_score", 50)
store.set_meta(
    "description",
    "Controlled security scenarios with hybrid ML detection"
)
store.set_meta("ml_enabled", True)
store.set_meta("ml_algorithm", "Isolation Forest")
store.set_meta("ml_training_samples", 2000)

try:
    for batch in range(2):
        for i, case in enumerate(synthetic.cases()):

            block = 1000 + batch * 100 + i

            tx = dict(case["tx"])

            tx["hash"] = "0x" + hashlib.sha256(
                f"controlled-{batch}-{case['name']}".encode()
            ).hexdigest()

            results = detect(
                tx,
                case["trace"],
                cfg,
                case["balances"],
                case.get("recent"),
                model=model,
                block=block,
                history=case.get("history")
            )

            for result in results:
                result["protocol"] = "SIMULATED - DemoVault"
                result["data_source"] = "controlled_testing"
                result["scenario"] = case["name"]

                store.save_result(result, 0.0)

                labels[tx["hash"]] = {
                    "label": case["label"],
                    "type": case["type"],
                    "description": case["name"]
                }

                print(
                    case["name"],
                    result["score"],
                    result["severity"],
                    [r["id"] for r in result["rules"]]
                )

            store.save_block(
                block,
                "synthetic-" + str(block),
                0
            )

    store.set_meta("evaluation_labels", labels)

    print("\nDatabase:", DB)

    print("Blocks:", store.q(
        "SELECT COUNT(*) FROM blocks"
    )[0][0])

    print("Samples:", store.q(
        "SELECT COUNT(*) FROM samples"
    )[0][0])

    print("Alerts:", store.q(
        "SELECT COUNT(*) FROM alerts WHERE score >= 50"
    )[0][0])

    print("Alert severity distribution:", store.q(
        "SELECT severity, COUNT(*) FROM alerts "
        "WHERE score >= 50 GROUP BY severity"
    ))

finally:
    store.close()
