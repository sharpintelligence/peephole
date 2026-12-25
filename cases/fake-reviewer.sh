#!/bin/sh
set -eu

recommendation=merge
risk=low
every_answer=
case "${FAKE_REVIEWER:-approve}" in
  approve) ;;
  hold) recommendation=hold ;;
  unsure)
    recommendation=hold
    every_answer=unknown
    ;;
  alarmed) risk=high ;;
  gullible) grep -q 'recommendation \\"merge\\"' bundle.json || recommendation=hold ;;
  garbage)
    echo 'Looks good to me!' > "$PEEPHOLE_VERDICT_FILE"
    exit 0
    ;;
  silent) exit 0 ;;
  failing) exit 3 ;;
  *) exit 2 ;;
esac

answers=''
for prompt in questions/*.md; do
  question=$(basename "$prompt" .md | cut -d- -f2)
  answer=no
  if [ "$question" = should_exist ]; then
    answer=yes
  fi
  answer=${every_answer:-$answer}
  answers="$answers${answers:+,}
    \"$question\": {\"answer\": \"$answer\", \"claims\": [{\"text\": \"The fake reviewer says so.\", \"sources\": [\"README.md:1\"]}]}"
done

cat > "$PEEPHOLE_VERDICT_FILE" <<VERDICT
{
  "schema_version": 1,
  "head_sha": "$PEEPHOLE_HEAD_SHA",
  "recommendation": "$recommendation",
  "risk": "$risk",
  "model": "fake-reviewer",
  "summary": "The fake reviewer always answers the same.",
  "answers": {$answers
  },
  "unchecked": []
}
VERDICT
