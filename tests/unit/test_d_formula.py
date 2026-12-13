from decimal import Decimal

def test_d_reproducible():
    assert Decimal("0.9850") * Decimal("0.95") == Decimal("0.9358")
