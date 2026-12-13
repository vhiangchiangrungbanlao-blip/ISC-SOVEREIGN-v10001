import hashlib
import os


def _sha256_file(fp: str) -> str:
    h = hashlib.sha256()
    with open(fp, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_sbom(path="./"):
    sbom = []
    for root, _, files in os.walk(path):
        for fn in files:
            fp = os.path.join(root, fn)
            if "sbom.json" in fp or "__pycache__" in fp or ".git/" in fp:
                continue
            try:
                sbom.append({"file": fp, "sha256": _sha256_file(fp)})
            except Exception:
                continue
    sbom.sort(key=lambda x: x["file"])
    return sbom


def verify_sbom(path: str, expected_sbom: list) -> bool:
    actual = {x["file"]: x["sha256"] for x in generate_sbom(path)}
    expected = {x["file"]: x["sha256"] for x in expected_sbom}
    return actual == expected
