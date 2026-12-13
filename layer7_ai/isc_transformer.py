import sys

sys.path.insert(0, ".")
from gate import calculate_D


def isc_attention(task, scores):
    D, decision = calculate_D(scores)
    return decision, D
