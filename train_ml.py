
import random
import json
from exploitmon.anomaly import AnomalyModel

rng = random.Random(42)
normal = []

for i in range(2000):

    activity = rng.choices(
        ["routine", "arbitrage", "large_withdrawal"],
        weights=[80, 15, 5]
    )[0]

    if activity == "routine":
        loss = rng.uniform(0, 0.025)
        price = 0.0
        flash = []
        calls = rng.randint(1, 4)
        depth = rng.randint(0, 2)
        contracts = rng.randint(1, 3)

    elif activity == "arbitrage":
        loss = rng.uniform(0, 0.01)
        price = rng.uniform(0, 0.05)
        flash = ["flash"]
        calls = rng.randint(3, 12)
        depth = rng.randint(2, 5)
        contracts = rng.randint(2, 6)

    else:
        loss = rng.uniform(0.10, 0.30)
        price = 0.0
        flash = []
        calls = rng.randint(1, 4)
        depth = rng.randint(0, 2)
        contracts = rng.randint(1, 3)

    normal.append({
        "loss_fraction": loss,
        "price_move": price,
        "reentry": 1,
        "flash_loans": flash,
        "calls": calls,
        "max_depth": depth,
        "contracts": contracts
    })

model = AnomalyModel()
trained = model.fit(
    {"DemoVault": normal},
    quantile=0.01
)

model.save("controlled_model.joblib")

metadata = {
    "algorithm": "Isolation Forest",
    "training_samples": len(normal),
    "training_source": "Calibrated synthetic features",
    "trees": 200,
    "features": 7,
    "quantile": 0.01,
    "protocols": trained,
    "random_seed": 42,
    "training_categories": [
        "Routine transactions",
        "Flash-loan arbitrage",
        "Legitimate large withdrawals"
    ]
}

with open("ml_metadata.json", "w") as f:
    json.dump(metadata, f, indent=2)

print(json.dumps(metadata, indent=2))
print("Model trained and saved successfully.")
