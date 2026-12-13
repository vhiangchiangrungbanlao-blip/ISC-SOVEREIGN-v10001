WEIGHTS = {
    "Safety": 0.20,
    "Ethics": 0.25,
    "Evidence": 0.15,
    "Logic": 0.15,
    "Law": 0.10,
    "Efficiency": 0.05,
    "Humanity": 0.05,
    "Truth": 0.05,
}
ETHICS_KILL = 0.5
ETHICS_THRESHOLD = 0.80
D_THRESHOLD = 0.90


def calculate_D(scores: dict):
    if scores.get("Ethics", 0) < ETHICS_KILL:
        return 0.0, "PURGE"
    if scores.get("Humanity", 1.0) <= 0:
        return 0.0, "PURGE"
    total_w = sum(WEIGHTS.get(k, 0) for k in scores)
    if total_w == 0:
        return 0.0, "PURGE"
    weighted = sum(scores[k] * WEIGHTS.get(k, 0) for k in scores) / total_w
    D = round(weighted * scores.get("Humanity", 1.0), 4)
    if D >= D_THRESHOLD and scores.get("Ethics", 0) >= ETHICS_THRESHOLD:
        return D, "RELEASE"
    if D >= 0.75:
        return D, "DEGRADED"
    if D >= 0.60:
        return D, "LIR"
    return D, "PURGE"
