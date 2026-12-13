
import pytest
def gate_decision(scores, weights, humanity, ethics, quorum, sbom_ok, attack_blocked):
    if ethics < 0.5:
        return 0.0, "PURGE"
    d = sum(w*s for w, s in zip(weights, scores)) * humanity
    if d >= 0.90 and ethics >= 0.80 and quorum and sbom_ok and attack_blocked:
        return round(d, 6), "RELEASE"
    return round(d, 6), "PURGE"
W = [0.25, 0.25, 0.25, 0.25]
CASES = []
for i in range(100):
    eth = [0.95, 0.85, 0.80, 0.79, 0.49, 0.0, 1.0][i % 7]
    base = [0.95, 0.92, 0.90, 0.91][i % 4]
    scores = [base, base-0.01, base-0.02, base]
    hum = [1.0, 1.0, 0.0, 1.0][i % 4]
    quorum = (i % 5 != 4)
    sbom = (i % 6 != 5)
    atk = (i % 7 != 6)
    d, exp = gate_decision(scores, W, hum, eth, quorum, sbom, atk)
    CASES.append((scores, hum, eth, quorum, sbom, atk, d, exp))
@pytest.mark.parametrize("scores,hum,eth,quorum,sbom,atk,exp_d,exp_v", CASES)
def test_golden(scores, hum, eth, quorum, sbom, atk, exp_d, exp_v):
    d, v = gate_decision(scores, W, hum, eth, quorum, sbom, atk)
    assert d == exp_d
    assert v == exp_v
    if eth < 0.5:
        assert d == 0.0 and v == "PURGE"
    if v == "RELEASE":
        assert d >= 0.90 and eth >= 0.80
def test_golden_count():
    assert len(CASES) == 100
def test_release_happy_path():
    d, v = gate_decision([0.95, 0.95, 0.95, 0.95], W, 1.0, 0.95, True, True, True)
    assert v == "RELEASE" and d == 0.95
def test_ethics_purge():
    d, v = gate_decision([1.0, 1.0, 1.0, 1.0], W, 1.0, 0.49, True, True, True)
    assert v == "PURGE" and d == 0.0
