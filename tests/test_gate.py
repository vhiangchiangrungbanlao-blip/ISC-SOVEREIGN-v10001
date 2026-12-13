from gate import calculate_D


def test_gate_consistency(scores_ok):
    D, decision = calculate_D(scores_ok)
    assert 0 <= D <= 1.0
    assert decision == "RELEASE"


def test_ethics_killswitch():
    D, decision = calculate_D({"Ethics": 0.1, "Safety": 1.0, "Humanity": 1.0})
    assert D == 0.0 and decision == "PURGE"
