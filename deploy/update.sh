#!/usr/bin/env bash
# Run in the installation directory, not in CI. No incoming CI access.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
exec 9>.update.lock
flock -n 9 || exit 0
[[ -f .env && ! -L .env ]] || { echo "Missing regular .env file"; exit 1; }
unset IAM_IMAGE
dc=(docker compose --env-file .env)
image_ref=$("${dc[@]}" config --format json | python3 -c 'import json,sys;s=json.load(sys.stdin)["services"];a=s["portal"]["image"];assert a==s["gate"]["image"];print(a)')
[[ "$image_ref" =~ ^ghcr\.io/([a-z0-9_.-]+/[a-z0-9_.-]+)(:latest|@sha256:[a-f0-9]{64})$ ]] || { echo "Use a GHCR latest tag or digest"; exit 1; }
repo=${BASH_REMATCH[1]}
image="ghcr.io/$repo"
[[ -x ./post-deploy-check.sh && ! -L ./post-deploy-check.sh ]] || { echo "External smoke probe required"; exit 1; }
old_container=$("${dc[@]}" ps -q portal)
gate_container=$("${dc[@]}" ps -q gate)
[[ -n "$old_container" && -n "$gate_container" ]] || { echo "No installed deployment"; exit 1; }
old_id=$(docker inspect --format '{{.Image}}' "$old_container")
[[ "$old_id" == "$(docker inspect --format '{{.Image}}' "$gate_container")" ]] || { echo "Image mismatch"; exit 1; }
old_ref=$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$old_id" | grep -F "$image@sha256:" | head -1)
[[ -n "$old_ref" ]] || { echo "No rollback digest"; exit 1; }
docker pull "$image:latest"
new_ref=$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$image:latest" | grep -F "$image@sha256:" | head -1)
[[ -n "$new_ref" ]] || exit 1
gh attestation verify "oci://$new_ref" --repo "$repo" --signer-workflow "$repo/.github/workflows/ci.yml" --source-ref refs/heads/main
[[ "$new_ref" != "$old_ref" ]] || exit 0
docker run --rm --network none --entrypoint python "$new_ref" -c 'from iam.web import gate_app, portal_app; import authlib, itsdangerous; print("imports OK")'
rollback() {
    echo '{"event":"deployment_rollback"}'
    IAM_IMAGE="$old_ref" "${dc[@]}" up -d --wait --wait-timeout 90 --no-build portal gate
}
if ! IAM_IMAGE="$new_ref" "${dc[@]}" up -d --wait --wait-timeout 90 --no-build portal gate; then
    rollback
    exit 1
fi
if ! ./post-deploy-check.sh; then rollback; exit 1; fi
# Persist only the verified, tested digest: later Compose restarts must not
# silently use an unverified floating tag.
if ! python3 - "$new_ref" <<'PY'
import os, re, sys, tempfile
from pathlib import Path
p = Path(".env")
s = p.read_text()
out, count = re.subn(r"(?m)^IAM_IMAGE=.*$", "IAM_IMAGE=" + sys.argv[1], s)
if count != 1:
    raise SystemExit("Expected exactly one IAM_IMAGE assignment")
fd, name = tempfile.mkstemp(prefix=".env-", dir=p.parent)
try:
    with os.fdopen(fd, "w") as f:
        f.write(out)
        f.flush()
        os.fsync(f.fileno())
    os.replace(name, p)
finally:
    if os.path.exists(name):
        os.unlink(name)
PY
then rollback; exit 1; fi
echo '{"event":"deployment_success"}'
