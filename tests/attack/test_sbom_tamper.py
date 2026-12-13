def test_sbom_tamper_must_block(tmp_path):
    from layer2_evidence.sbom_generator import generate_sbom, verify_sbom

    f = tmp_path / "a.py"
    f.write_text("x=1")
    sbom = generate_sbom(str(tmp_path))
    f.write_text("x=999 # tampered")
    assert verify_sbom(str(tmp_path), sbom) is False


def test_sbom_clean_must_pass(tmp_path):
    from layer2_evidence.sbom_generator import generate_sbom, verify_sbom

    (tmp_path / "a.py").write_text("x=1")
    sbom = generate_sbom(str(tmp_path))
    assert verify_sbom(str(tmp_path), sbom) is True
