#!/bin/sh
# Fails when a commit of the range has an AI as its author or committer. The owner of the repository is the author,
# and the assistant is named in a Co-Authored-By trailer. Usage: scripts/check-authors.sh [range], default HEAD.
set -eu
log=$(git log --format='%h %ae %ce' "${1:-HEAD}")
bad=$(printf '%s\n' "$log" | grep -E '@anthropic\.com( |$)' || true)
if [ -n "$bad" ]; then
  echo "Commits authored or committed as an AI (hash, author, committer):"
  echo "$bad"
  echo "Set user.name and user.email to the owner, then: git commit --amend --reset-author"
  exit 1
fi
