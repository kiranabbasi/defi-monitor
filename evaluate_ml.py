
import json
from exploitmon import synthetic
from exploitmon.detector import detect
from exploitmon.anomaly import AnomalyModel

model = AnomalyModel.load("controlled_model.joblib")
cfg = synthetic.config()
threshold = cfg["thresholds"]["alert_score"]
rows = []

for case in synthetic.cases():
    args = (
        case["tx"],
        case["trace"],
        cfg,
        case["balances"],
        case.get("recent")
    )

    plain = detect(
        *args,
        block=case["block"],
        history=case.get("history")
    )

    hybrid = detect(
        *args,
        model=model,
        block=case["block"],
        history=case.get("history")
    )

    for a, b in zip(plain, hybrid):
        rows.append({
            "scenario": case["name"],
            "label": case["label"],
            "protocol": b["protocol"],
            "rules_score": a["score"],
            "hybrid_score": b["score"],
            "anomalous": b["anomalous"],
            "score_change": b["score"] - a["score"],
            "rules": [r["id"] for r in b["rules"]]
        })


def metrics(key):
    tp = fp = tn = fn = 0

    for row in rows:
        attack = row["label"] == "attack"
        flagged = row[key] >= threshold

        tp += int(attack and flagged)
        fp += int(not attack and flagged)
        tn += int(not attack and not flagged)
        fn += int(attack and not flagged)

    def rate(a, b):
        return a / b if b else None

    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": rate(tp, tp + fp),
        "recall": rate(tp, tp + fn),
        "f1": rate(2 * tp, 2 * tp + fp + fn),
        "accuracy": rate(tp + tn, tp + tn + fp + fn),
        "false_positive_rate": rate(fp, fp + tn)
    }


results = {
    "dataset": "Controlled security scenarios",
    "threshold": threshold,
    "rules_only": metrics("rules_score"),
    "hybrid": metrics("hybrid_score"),
    "anomalies": sum(r["anomalous"] for r in rows),
    "scenarios": rows
}

with open("ml_results.json", "w") as f:
    json.dump(results, f, indent=2)

print(json.dumps(results, indent=2))
