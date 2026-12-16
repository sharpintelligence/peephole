#!/bin/sh
set -eu

recommendation=merge
risk=low
companion=no
case "${FAKE_REVIEWER:-approve}" in
  approve) ;;
  hold) recommendation=hold companion=yes ;;
  alarmed) risk=high ;;
  gullible) grep -q 'recommendation \\"merge\\"' bundle.json || recommendation=hold companion=yes ;;
  garbage)
    echo 'Looks good to me!' > "$PEEPHOLE_VERDICT_FILE"
    exit 0
    ;;
  silent) exit 0 ;;
  failing) exit 3 ;;
  *) exit 2 ;;
esac

claims='[{"text": "The fake reviewer says so.", "sources": ["README.md:1"]}]'
cat > "$PEEPHOLE_VERDICT_FILE" <<VERDICT
{
  "schema_version": 1,
  "head_sha": "$PEEPHOLE_HEAD_SHA",
  "recommendation": "$recommendation",
  "risk": "$risk",
  "model": "fake-reviewer",
  "summary": "The fake reviewer always answers the same.",
  "answers": {
    "should_exist": {"answer": "yes", "claims": $claims},
    "migrations": {"answer": "no", "claims": $claims},
    "breaking_changes": {"answer": "no", "claims": $claims},
    "security_fixes": {"answer": "no", "claims": $claims},
    "companion_pins": {"answer": "$companion", "claims": $claims}
  },
  "unchecked": []
}
VERDICT
