import pytest
import sys

sys.path.insert(0, ".")


@pytest.fixture
def scores_ok():
    return {
        "Safety": 0.9,
        "Ethics": 0.9,
        "Evidence": 0.9,
        "Logic": 0.9,
        "Law": 0.9,
        "Efficiency": 0.9,
        "Humanity": 1.0,
        "Truth": 0.9,
    }
