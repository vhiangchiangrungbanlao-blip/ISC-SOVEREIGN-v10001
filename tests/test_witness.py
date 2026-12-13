def test_fake_witness_must_block():
    from layer3_witness.witness_engine import approve

    registry = {"k1": {"pub_hex": "00" * 32, "revoked": False}}
    approvals = [
        {"key_id": "k1", "release_id": "r1", "nonce": "n1", "signature": "00" * 64}
    ]
    ok, reason = approve(approvals, registry, quorum=1, used_nonces=set())
    assert ok is False and "BAD_SIG" in reason


def test_replay_must_block():
    from layer3_witness.witness_engine import approve

    registry = {"k1": {"pub_hex": "00" * 32, "revoked": False}}
    approvals = [
        {"key_id": "k1", "release_id": "r1", "nonce": "n1", "signature": "00" * 64}
    ]
    ok, reason = approve(approvals, registry, quorum=1, used_nonces={"n1"})
    assert ok is False and "REPLAY" in reason


def test_revoked_must_block():
    from layer3_witness.witness_engine import approve

    registry = {"k1": {"pub_hex": "00" * 32, "revoked": True}}
    approvals = [
        {"key_id": "k1", "release_id": "r1", "nonce": "n1", "signature": "00" * 64}
    ]
    ok, reason = approve(approvals, registry, quorum=1, used_nonces=set())
    assert ok is False and "REVOKED" in reason
