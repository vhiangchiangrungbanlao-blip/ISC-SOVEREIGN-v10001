import re
import json
import hashlib

RULE_RE = re.compile(
    r"^(?P<id>[A-Z]+-RULE-\d+)\s*\|\s*(?P<stmt>.+?)\s*\|\s*SEVERITY:(?P<sev>BLOCKING|WARNING)\s*\|\s*TEST:(?P<test>\S+)\s*$"
)
ISC_DICTIONARY = {
    "ธรรมะ": {"ai_rule": "Ethics>=0.8 AND harm==0"},
    "อธรรม": {"ai_rule": "Ethics<0.5 OR tampered==True"},
    "การตัดสินใจ": {"ai_rule": "D>=0.90 ? RELEASE : PURGE"},
}


def parse_md_to_ast(md_text):
    rules = []
    for line in md_text.splitlines():
        m = RULE_RE.match(line.strip())
        if m:
            rules.append(m.groupdict())
    canon = json.dumps(rules, sort_keys=True, ensure_ascii=False)
    ast = {
        "type": "Constitution",
        "version": "ISC-Sovereign v10001",
        "dictionary": ISC_DICTIONARY,
        "rules": rules,
        "rule_count": len(rules),
        "sha256": hashlib.sha256(canon.encode()).hexdigest(),
    }
    return json.dumps(ast, ensure_ascii=False, indent=2)
