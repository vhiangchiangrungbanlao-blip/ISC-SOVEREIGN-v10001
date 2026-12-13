import json


def compile_to_rego(ast_json):
    ast = json.loads(ast_json) if isinstance(ast_json, str) else ast_json
    lines = [
        "package isc.sovereign.v10001",
        "import rego.v1",
        "default allow := false",
        "ETHICS_THRESHOLD := 0.8",
        "D_THRESHOLD := 0.90",
        "",
    ]
    for r in ast.get("rules", []):
        lines.append(f"# {r['id']}: {r['stmt']} | TEST={r['test']}")
    lines.append(
        'deny contains msg if { input.scores.Ethics < 0.5; msg := "ETHICS_KILLSWITCH_PURGE" }'
    )
    lines.append("allow if {")
    lines.append("    input.scores.Ethics >= ETHICS_THRESHOLD")
    lines.append("    input.D >= D_THRESHOLD")
    lines.append("    input.public_verified == true")
    lines.append("    input.sbom_tampered == false")
    lines.append("    input.witness_ok == true")
    lines.append("}")
    lines.append('decision := "RELEASE" if { allow }')
    lines.append('decision := "PURGE" if { not allow }')
    return "\n".join(lines) + "\n"
