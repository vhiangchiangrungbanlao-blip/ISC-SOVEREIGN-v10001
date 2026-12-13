import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def load_registry(path="registry.json"):
    p = Path(path)
    return json.loads(p.read_text()) if p.exists() else {}


def verify_signature(pub_hex: str, message: bytes, sig_hex: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub.verify(bytes.fromhex(sig_hex), message)
        return True
    except Exception:
        return False


def approve(approvals: list, registry: dict, quorum: int, used_nonces: set):
    seen = set()
    valid = 0
    for a in approvals:
        kid = a["key_id"]
        if registry.get(kid, {}).get("revoked"):
            return False, f"KEY_REVOKED:{kid}"
        nonce = a["nonce"]
        if nonce in used_nonces or nonce in seen:
            return False, f"REPLAY:{nonce}"
        seen.add(nonce)
        msg = json.dumps(
            {"release": a["release_id"], "nonce": nonce}, sort_keys=True
        ).encode()
        if kid not in registry:
            return False, f"UNKNOWN_KEY:{kid}"
        if not verify_signature(registry[kid]["pub_hex"], msg, a["signature"]):
            return False, f"BAD_SIG:{kid}"
        valid += 1
    if valid < quorum:
        return False, f"QUORUM_FAIL:{valid}/{quorum}"
    return True, f"QUORUM_OK:{valid}/{quorum}"
