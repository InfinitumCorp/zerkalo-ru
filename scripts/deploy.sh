#!/bin/bash
# Package Zerkalo Russia on this PC and install it on the server: the web service, the zerkalo source at
# the pinned commit, its Python wheels (no anthropic), llama.cpp and the model. The server never needs
# GitHub, PyPI or Hugging Face, which are often unreachable from inside Russia.
# Usage: bash scripts/deploy.sh            (everything comes from site.env)
#        DRY_RUN=1 bash scripts/deploy.sh  (build the package only, keep the .tgz here; no model download)
# Remote commands are built here on purpose (paths and sums from site.env), so:
# shellcheck disable=SC2029,SC2016
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. ./site.env
: "${NAME:?}" "${SOURCE_REPO:?}" "${SOURCE_SHA:?}" "${SSH_HOST:?}" "${LLAMA_BUILD:?}" "${LLAMA_SHA256:?}" \
  "${MODEL_URL:?}" "${MODEL_SHA256:?}"
SSH_OPTS=(-o ConnectTimeout=30 -o ConnectionAttempts=5 -o ServerAliveInterval=15 -o ServerAliveCountMax=8)
CACHE=${ZERKALO_CACHE:-$HOME/.cache/zerkalo-ru}
PY=${PYTHON:-python3}
command -v "$PY" >/dev/null || PY=python
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$CACHE"
retry() { local n; for n in 1 2 3 4 5; do "$@" && return 0; echo "retry $n: $*" >&2; sleep 5; done; return 1; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
fetch() { # $1 url, $2 file in cache, $3 sha256
  local f=$CACHE/$2
  if [ ! -f "$f" ] || [ "$(sha "$f")" != "$3" ]; then
    retry curl -fL --retry 3 -C - -o "$f.part" "$1"
    [ "$(sha "$f.part")" = "$3" ] || { echo "[$NAME] checksum mismatch for $2" >&2; rm -f "$f.part"; exit 1; }
    mv "$f.part" "$f"
  fi
}

echo "[$NAME] fetching $SOURCE_REPO@$SOURCE_SHA"
retry curl -fsSL --retry 3 -o "$TMP/src.tgz" "https://codeload.github.com/$SOURCE_REPO/tar.gz/$SOURCE_SHA"
mkdir -p "$TMP/src" "$TMP/pkg/zerkalo-src" "$TMP/pkg/wheels"
tar --force-local -xzf "$TMP/src.tgz" --strip-components=1 -C "$TMP/src" 2>/dev/null || tar -xzf "$TMP/src.tgz" --strip-components=1 -C "$TMP/src"
cp -r "$TMP/src/zerkalo" "$TMP/src/LICENSE" "$TMP/src/THIRD_PARTY_NOTICES" "$TMP/pkg/zerkalo-src/"
[ -d "$TMP/src/data" ] && cp -r "$TMP/src/data" "$TMP/pkg/zerkalo-src/"
# Runtime dependencies for Ubuntu 24.04's Python 3.12, never the anthropic SDK.
# cryptography is needed by server/inf5.py (inf512-v1 encryption at rest).
retry "$PY" -m pip download -q --only-binary=:all: --implementation cp --python-version 3.12 \
  --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 --platform manylinux_2_28_x86_64 \
  -d "$TMP/pkg/wheels" "pydantic>=2.6" "networkx>=3.2" "pyyaml>=6.0" "cryptography>=42"
if compgen -G "$TMP/pkg/wheels/[aA]nthropic*" >/dev/null; then echo "[$NAME] anthropic must not be shipped" >&2; exit 1; fi
cp -r server web "$TMP/pkg/"
fetch "https://github.com/ggml-org/llama.cpp/releases/download/$LLAMA_BUILD/llama-$LLAMA_BUILD-bin-ubuntu-x64.tar.gz" \
  "llama-$LLAMA_BUILD-bin-ubuntu-x64.tar.gz" "$LLAMA_SHA256"
cp "$CACHE/llama-$LLAMA_BUILD-bin-ubuntu-x64.tar.gz" "$TMP/pkg/llama.tgz"
tar -czf "$TMP/$NAME.tgz" -C "$TMP/pkg" .
echo "[$NAME] package $(du -h "$TMP/$NAME.tgz" | cut -f1), $(tar -tzf "$TMP/$NAME.tgz" 2>/dev/null | grep -vc '/$' || true) files"
if [ "${DRY_RUN:-}" = 1 ]; then
  cp "$TMP/$NAME.tgz" "${DRY_RUN_OUT:-./$NAME-$SOURCE_SHA.tgz}"
  echo "[$NAME] DRY_RUN=1: package kept, nothing uploaded"; exit 0
fi

# The model (2.5 GB) goes up once, resuming after dropped connections, and is checked on the server.
MODEL_FILE=$(basename "$MODEL_URL")
fetch "$MODEL_URL" "$MODEL_FILE" "$MODEL_SHA256"
remote="/tmp/$MODEL_FILE.part"
if ! ssh "${SSH_OPTS[@]}" "$SSH_HOST" "test \"\$(sudo cat /var/lib/llama/model.sha256 2>/dev/null)\" = $MODEL_SHA256"; then
  total=$(stat -c %s "$CACHE/$MODEL_FILE")
  for _ in $(seq 1 40); do
    have=$(ssh "${SSH_OPTS[@]}" "$SSH_HOST" "stat -c %s $remote 2>/dev/null || echo 0") || { sleep 5; continue; }
    [ "$have" -ge "$total" ] && break
    echo "[$NAME] model upload: $((have / 1048576)) of $((total / 1048576)) MB"
    tail -c +"$((have + 1))" "$CACHE/$MODEL_FILE" | ssh "${SSH_OPTS[@]}" "$SSH_HOST" "cat >> $remote" || sleep 5
  done
  echo "[$NAME] model uploaded"
fi
retry ssh "${SSH_OPTS[@]}" "$SSH_HOST" "cat > /tmp/$NAME-$SOURCE_SHA.tgz" < "$TMP/$NAME.tgz"
retry bash -c '{ cat site.env; echo "MODEL_PART=$1"; cat scripts/setup.sh; } | ssh "${@:2}" bash -s' _ "$remote" "${SSH_OPTS[@]}" "$SSH_HOST"
echo "[$NAME] deployed $SOURCE_SHA to $SSH_HOST"
