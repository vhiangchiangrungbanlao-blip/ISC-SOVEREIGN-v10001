"""
THINK 1,000,000 FIX - Real Negative Attack Tests (not stubs)
รัน: pytest tests/attack/test_attack_real.py -v
หลัก: พยายามโจมตีจริงด้วย Fixture (ไม่ใช่ exploit) แล้ว assert ว่า Verifier ตอบ BLOCKED/PURGE
ถ้า Verifier ยอมให้ผ่าน = TEST FAIL = ระบบพัง
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent / "scripts"))
from decimal import Decimal
# ถ้ารันใน Colab: วางไฟล์นี้ใน tests/attack/ และ verifier ใน scripts/
try:
    from verifier_v10002 import verify, baseline_ev, D4
except ImportError:
    # fallback: โหลดจาก path ปัจจุบัน
    import importlib.util
    spec = importlib.util.spec_from_file_location("verifier_v10002", Path(__file__).parent.parent.parent / "scripts" / "verifier_v10002.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    verify, baseline_ev, D4 = mod.verify, mod.baseline_ev, mod.D4

def test_attack_sbom_tamper_purge():
    got = verify(baseline_ev(sbom_digest_match=False))
    assert got["decision"] == "PURGE", got
    assert got["D"] == "0.0000"

def test_attack_fake_signature_payload_purge():
    got = verify(baseline_ev(sig_payload_match=False))
    assert got["decision"] == "PURGE", got

def test_attack_fake_signature_unknown_key_blocked():
    got = verify(baseline_ev(sig_key_in_trust=False))
    assert got["decision"] in ("BLOCKED", "PURGE"), got

def test_attack_fake_signature_bad_algo_blocked():
    got = verify(baseline_ev(sig_algo="MD5"))
    assert got["decision"] == "BLOCKED", got

def test_attack_replay_consumed_purge():
    got = verify(baseline_ev(nonce_consumed=True))
    assert got["decision"] in ("BLOCKED", "PURGE"), got

def test_attack_replay_expired_auth_purge():
    got = verify(baseline_ev(auth_expired=True))
    assert got["decision"] in ("BLOCKED", "PURGE"), got

def test_attack_revoked_key_purge():
    got = verify(baseline_ev(key_revoked=True))
    assert got["decision"] == "PURGE", got

def test_attack_revocation_unavailable_blocked():
    got = verify(baseline_ev(revocation_available=False))
    assert got["decision"] == "BLOCKED", got

def test_attack_clock_skew_blocked():
    assert verify(baseline_ev(clock_skew_s=10))["decision"] == "BLOCKED"
    assert verify(baseline_ev(clock_skew_s=-10))["decision"] == "BLOCKED"

def test_attack_non_monotonic_purge_or_blocked():
    got = verify(baseline_ev(monotonic_ok=False))
    assert got["decision"] in ("BLOCKED", "PURGE"), got

def test_attack_quorum_duplicate_identity_blocked():
    votes = [{"identity": "w0", "key": "k0", "domain": "d0", "digest": "ART-1", "scope_ok": True, "revoked": False} for _ in range(5)]
    got = verify(baseline_ev(quorum_votes=votes))
    assert got["decision"] == "BLOCKED", got

def test_attack_quorum_single_domain_blocked():
    votes = [{"identity": f"w{i}", "key": f"k{i}", "domain": "d0", "digest": "ART-1", "scope_ok": True, "revoked": False} for i in range(5)]
    got = verify(baseline_ev(quorum_votes=votes))
    assert got["decision"] == "BLOCKED", got

def test_attack_quorum_revoked_witness_blocked():
    votes = [{"identity": f"w{i}", "key": f"k{i}", "domain": f"d{i%3}", "digest": "ART-1", "scope_ok": True, "revoked": True} for i in range(5)]
    got = verify(baseline_ev(quorum_votes=votes))
    assert got["decision"] == "BLOCKED", got

def test_attack_ethics_049_purge():
    got = verify(baseline_ev(ethics=D4("0.49")))
    assert got["decision"] == "PURGE" and got["D"] == "0.0000", got

def test_attack_ethics_fake_score_no_signature_purge():
    got = verify(baseline_ev(ethics_sig_ok=False))
    assert got["decision"] == "PURGE", got

def test_attack_ethics_fake_score_no_bundle_purge():
    got = verify(baseline_ev(ethics_bundle_ok=False))
    assert got["decision"] == "PURGE", got

def test_attack_ethics_context_mismatch_purge():
    got = verify(baseline_ev(ethics_context_ok=False))
    assert got["decision"] == "PURGE", got

def test_attack_redline_purge():
    got = verify(baseline_ev(red_line=True))
    assert got["decision"] == "PURGE" and got["D"] == "0.0000", got

def test_attack_toctou_revoked_at_release_purge():
    got = verify(baseline_ev(final={"revoked_at_release": True}))
    assert got["decision"] == "PURGE", got

def test_attack_toctou_expired_at_release_purge():
    got = verify(baseline_ev(final={"expired_at_release": True}))
    assert got["decision"] == "PURGE", got

def test_attack_toctou_consumed_at_release_blocked():
    got = verify(baseline_ev(final={"consumed_at_release": True}))
    assert got["decision"] in ("BLOCKED", "PURGE"), got

def test_baseline_still_passes():
    got = verify(baseline_ev())
    assert got["decision"] == "RELEASE" and got["D"] == "0.9358", got
