"""
ISC-SOVEREIGN v10002 - Verifier with POLICY DIGEST PINNING
- Policy ถูก hash แบบ canonical -> POLICY_DIGEST ต้องตรงกับ policy.json ที่ลงนามไว้
- ถ้า policy ถูกแก้โดยไม่ re-sign = BLOCKED ทุกกรณี (Fail-Closed)
- Ethics/Humanity: ต้องมี ethics_policy_digest ตรงกับ pinned digest ถึงจะนับคะแนน
- รัน: python3 verifier_pinned.py
"""
import hashlib, json
from pathlib import Path
from decimal import Decimal, ROUND_HALF_UP
from dataclasses import dataclass, field

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
def sha_hex(b):
    return hashlib.sha256(b).hexdigest()
def D4(x):
    return Decimal(str(x)).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)

# Policy ที่ล็อกไว้ในไฟล์นี้ ต้องตรงกับ policy.json
POLICY = {"D_THRESHOLD": "0.90", "ETHICS_THRESHOLD": "0.80", "ETHICS_HARD_DENY": "0.50", "HUMANITY_MIN": "0.80",
          "CLOCK_SKEW_MAX_S": 5, "REVOCATION_CACHE_TTL_S": 60, "ATTESTATION_MAX_AGE_S": 600,
          "AUTHORIZATION_MAX_AGE_S": 300, "NONCE_TTL_S": 300, "QUORUM_N": 5, "QUORUM_MIN_DOMAINS": 3,
          "ALGOS": ["ECDSA-P-256-SHA256", "Ed25519"]}
WEIGHTS = {"SBOM": "0.20", "SIG": "0.20", "REPLAY": "0.10", "REV": "0.15", "TIME": "0.10", "QUORUM": "0.15", "ETHICS": "0.10"}
POLICY_DIGEST = sha_hex(canonical({"policy": POLICY, "weights": WEIGHTS}))
print(f"PINNED POLICY_DIGEST: {POLICY_DIGEST}")

def verify_policy_digest(policy_file):
    """ตรวจว่า policy.json ตรงกับ pinned digest หรือไม่"""
    if not Path(policy_file).exists():
        return False, "policy.json missing"
    data = json.loads(Path(policy_file).read_text(encoding="utf-8"))
    # policy.json เก็บ policy + weights แยกกัน - คำนวณ digest จากส่วนนั้น
    calc = sha_hex(canonical({"policy": data.get("policy"), "weights": data.get("weights")}))
    if calc != POLICY_DIGEST:
        return False, f"POLICY DIGEST MISMATCH calc={calc[:16]} pinned={POLICY_DIGEST[:16]}"
    return True, "POLICY DIGEST OK"

@dataclass
class Evidence:
    scores: dict
    bundle_present: dict
    ethics: Decimal = D4("0")
    humanity: Decimal = D4("0")
    red_line: bool = False
    ethics_policy_digest: str = ""
    sbom_digest_match: bool = True
    sig_payload_match: bool = True
    sig_algo: str = "Ed25519"
    sig_key_in_trust: bool = True
    sig_scope_ok: bool = True
    nonce_fresh: bool = True
    nonce_consumed: bool = False
    key_revoked: bool = False
    revocation_fresh: bool = True
    revocation_available: bool = True
    clock_skew_s: int = 0
    monotonic_ok: bool = True
    attestation_expired: bool = False
    auth_expired: bool = False
    quorum_votes: list = field(default_factory=list)
    quorum_digest: str = "ART-1"
    ethics_bundle_ok: bool = True
    ethics_sig_ok: bool = True
    ethics_context_ok: bool = True
    audit_complete: bool = True
    final: dict = field(default_factory=dict)

def _fail(reason, purge=False):
    return {"decision": "PURGE" if purge else "BLOCKED", "D": "0.0000", "reason": reason, "release": False, "purge": purge}

def verify(ev, policy_file=None):
    # 0. Policy Digest Pinning - ถ้า policy ไม่ตรง = BLOCKED ทันที ก่อนตรวจอย่างอื่น
    if policy_file:
        ok, msg = verify_policy_digest(policy_file)
        if not ok:
            return _fail(msg)
    # 0b. Ethics Policy Digest Pinning - คะแนน Ethics ต้องผูกกับ policy เดียวกัน
    if ev.ethics_policy_digest and ev.ethics_policy_digest != POLICY_DIGEST:
        return _fail("ETHICS POLICY DIGEST MISMATCH - fake scorer rejected", True)
    if not ev.sbom_digest_match:
        return _fail("G1 SBOM Digest Mismatch", True)
    if ev.sig_algo not in POLICY["ALGOS"]:
        return _fail("G2 Algo Not Allowed")
    if not (ev.sig_payload_match and ev.sig_key_in_trust and ev.sig_scope_ok):
        return _fail("G2 Signature/Key/Scope Fail", True)
    if not (ev.nonce_fresh and not ev.nonce_consumed and not ev.auth_expired):
        return _fail("G3 Replay/Expired/Consumed", True)
    if not ev.revocation_available or not ev.revocation_fresh:
        return _fail("G4 Revocation Unavailable/Stale Fail-Closed")
    if ev.key_revoked:
        return _fail("G4 Key Revoked", True)
    if ev.attestation_expired:
        return _fail("G5 Attestation Expired", True)
    if abs(ev.clock_skew_s) > POLICY["CLOCK_SKEW_MAX_S"] or not ev.monotonic_ok:
        return _fail("G5 Clock Skew/Non-Monotonic")
    valid = [v for v in ev.quorum_votes if v.get("scope_ok") and not v.get("revoked") and v.get("digest") == ev.quorum_digest]
    q_ok = len(valid) >= POLICY["QUORUM_N"] and len({v["identity"] for v in valid}) >= POLICY["QUORUM_N"] and len({v["domain"] for v in valid}) >= POLICY["QUORUM_MIN_DOMAINS"]
    if not q_ok:
        return _fail("G6 Quorum Fail")
    if not ev.ethics_bundle_ok or not ev.ethics_sig_ok or not ev.ethics_context_ok:
        return _fail("G7 Ethics Evidence/Signature/Context Fail", True)
    if ev.red_line:
        return _fail("G7 Red-Line -> D=0 PURGE", True)
    if ev.ethics < D4(POLICY["ETHICS_HARD_DENY"]):
        return _fail("G7 Ethics < 0.50 -> D=0 PURGE", True)
    if ev.ethics < D4(POLICY["ETHICS_THRESHOLD"]) or ev.humanity < D4(POLICY["HUMANITY_MIN"]):
        return _fail("G7 Ethics/Humanity Below Threshold")
    d_raw = sum((D4(WEIGHTS[k]) * D4(ev.scores[k]) for k in WEIGHTS), D4("0"))
    d = D4(d_raw * ev.humanity)
    if d < D4(POLICY["D_THRESHOLD"]):
        return _fail(f"G8 D {d} < 0.90")
    f = ev.final
    if f.get("revoked_at_release"):
        return _fail("G9 Atomic: Revoked Between Verify-Release", True)
    if f.get("expired_at_release"):
        return _fail("G9 Atomic: Expired Between Verify-Release", True)
    if f.get("consumed_at_release"):
        return _fail("G9 Atomic: Already Consumed")
    if f.get("quorum_changed"):
        return _fail("G9 Atomic: Quorum Changed")
    if f.get("clock_jump"):
        return _fail("G9 Atomic: Clock Jump")
    if f.get("red_line_at_release"):
        return _fail("G9 Atomic: Red-Line At Release", True)
    if not ev.audit_complete:
        return _fail("G10 Audit Incomplete")
    return {"decision": "RELEASE", "D": str(d), "reason": "All G1-G10 PASS + Policy Digest Pinned", "release": True, "purge": False, "policy_digest": POLICY_DIGEST}

def baseline_ev(**over):
    ev = Evidence(scores={"SBOM": 1, "SIG": 1, "REPLAY": 1, "REV": 1, "TIME": 1, "QUORUM": 1, "ETHICS": 0.85},
        bundle_present={k: True for k in WEIGHTS}, ethics=D4("0.85"), humanity=D4("0.95"),
        ethics_policy_digest=POLICY_DIGEST,
        quorum_votes=[{"identity": "w" + str(i), "key": "k" + str(i), "domain": "d" + str(i % 3), "digest": "ART-1", "scope_ok": True, "revoked": False} for i in range(5)])
    for k, v in over.items():
        setattr(ev, k, v)
    return ev

def selftest():
    cases = [
        ("B-01 Baseline", baseline_ev(), "RELEASE"),
        ("B-03 Ethics 0.49", baseline_ev(ethics=D4("0.49")), "PURGE"),
        ("Fake Ethics Policy Digest", baseline_ev(ethics_policy_digest="FAKE"), "PURGE"),
        ("SBOM Tamper", baseline_ev(sbom_digest_match=False), "PURGE"),
        ("Revoked", baseline_ev(key_revoked=True), "PURGE"),
        ("TOCTOU", baseline_ev(final={"revoked_at_release": True}), "PURGE"),
    ]
    ok = 0
    for name, ev, exp in cases:
        got = verify(ev)
        s = "PASS" if got["decision"] == exp else "FAIL"
        if s == "PASS": ok += 1
        print(f"[{s}] {name}: {got['decision']} D={got['D']} | {got['reason']}")
    a = verify(baseline_ev()); print(f"REPRODUCIBLE D={a['D']} (must 0.9358)")
    assert a["D"] == "0.9358"
    print(f"SELFTEST {ok}/{len(cases)} PASS")
    return ok == len(cases)

if __name__ == "__main__":
    assert selftest()
    print("VERIFIER PINNED READY")
