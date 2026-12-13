import json
import os
import datetime
import sys

sys.path.insert(0, ".")
from gate import calculate_D


def build_console(scores, witness, attacks):
    D, status = calculate_D(scores)
    report = {
        "timestamp": datetime.datetime.now().isoformat(),
        "D": D,
        "status": status,
        "witness_approved": bool(witness),
        "attacks_blocked": attacks,
        "truth_source": "reports/master-console.json",
        "gate": "gate.py::calculate_D (single source)",
    }
    os.makedirs("reports", exist_ok=True)
    with open("reports/master-console.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    return report


if __name__ == "__main__":
    print(
        build_console(
            {
                "Safety": 0.9,
                "Ethics": 0.9,
                "Evidence": 0.9,
                "Logic": 0.9,
                "Law": 0.9,
                "Efficiency": 0.9,
                "Humanity": 1.0,
                "Truth": 0.9,
            },
            True,
            True,
        )
    )
