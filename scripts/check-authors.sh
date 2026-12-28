#!/bin/sh
# Fails when a commit of the range has an AI as its author, committer or co-author. The owner of the repository is the
# author, and AI help is named in an "Assisted-by:" trailer. Usage: scripts/check-authors.sh [range], default HEAD.
set -eu
range=${1:-HEAD}
# Commits up to this one carry a Co-Authored-By trailer and stay as they are.
old=62d9bc5e2fa956b84bec95233cd59f90e169d7fa
log=$(git log --format='%h %ae %ce' "$range")
bad=$(printf '%s\n' "$log" | grep -E '@anthropic\.com( |$)' || true)
if [ -n "$bad" ]; then
  echo "Commits authored or committed as an AI (hash, author, committer):"
  echo "$bad"
  echo "Set user.name and user.email to the owner, then: git commit --amend --reset-author"
  exit 1
fi
# Without the old commit (a shallow or rewritten history) every commit of the range is checked.
if git cat-file -e "$old^{commit}" 2>/dev/null; then
  new=$(git rev-list "$range" "^$old")
else
  new=$(git rev-list "$range")
fi
for commit in $new; do
  if git log -1 --format=%B "$commit" | grep -qiE '^co-authored-by:.*(claude|anthropic)'; then
    echo "$(git log -1 --format='%h %s' "$commit"): names an AI as co-author. Write \"Assisted-by: Claude\" instead."
    exit 1
  fi
done
