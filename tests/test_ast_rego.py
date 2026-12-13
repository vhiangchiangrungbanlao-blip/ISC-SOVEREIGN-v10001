def test_ast_to_rego():
    from layer1_ast.ast_parser import parse_md_to_ast
    from layer4_rego.constitution_compiler import compile_to_rego
    import json

    md = "CI-RULE-074 | Rollback Failure SHALL NOT Produce Success State | SEVERITY:BLOCKING | TEST:test_rollback_failure\n"
    ast = json.loads(parse_md_to_ast(md))
    assert ast["rule_count"] == 1
    rego = compile_to_rego(ast)
    assert "CI-RULE-074" in rego
    assert "default allow := false" in rego
