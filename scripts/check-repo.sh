#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if command -v cargo >/dev/null 2>&1 && [ "${GITHUB_ACTIONS:-}" != "true" ]; then
  echo "cargo hanya boleh dijalankan di GitHub Actions" >&2
  exit 1
fi

if find . -path ./.git -prune -o -type f \( -name nodes.txt -o -name proxies.txt -o -name proxies_banned.txt -o -name new_node_urls.txt -o -name nodes_meta.json -o -name state.json \) -print | grep -q .; then
  echo "file state sensitif ditemukan di repo" >&2
  exit 1
fi

if grep -R -n -E 'todo!|unimplemented!|unsafe[[:space:]]*\{' src; then
  echo "stub atau unsafe ditemukan" >&2
  exit 1
fi

big=$(find . \( -path ./.git -o -path ./target \) -prune -o -type f -size +2M -print)
if [ -n "$big" ]; then
  echo "file besar/artefak ditemukan di source repo:" >&2
  printf '%s\n' "$big" >&2
  exit 1
fi

echo "check-repo: bersih"
