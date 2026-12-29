#!/usr/bin/env bash
# Run from the deployed compose directory on the host. No incoming CI access.
set -euo pipefail
cd "$(dirname "$0")"
exec 9>.update.lock
flock -n 9 || exit 0
repo=${IAM_REPOSITORY:-thomasimmer/traefik-access-manager}
image="ghcr.io/$repo"
[[ "$repo" =~ ^[a-z0-9_.-]+/[a-z0-9_.-]+$ ]] || exit 1
# Initial deployment is manual. Updates require an independently configured probe.
[[ -x ./post-deploy-check.sh ]] || { echo "External smoke probe required"; exit 1; }
# Updates require an existing healthy deployment.
old_container=$(docker compose ps -q portal)
[[ -n "$old_container" ]] || { echo "No installed portal"; exit 1; }
old_id=$(docker inspect --format '{{.Image}}' "$old_container")
old_ref=$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$old_id" | grep -F "$image@sha256:" | head -1)
[[ -n "$old_ref" ]] || { echo "No rollback digest"; exit 1; }
docker pull "$image:latest"
new_ref=$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$image:latest" | grep -F "$image@sha256:" | head -1)
[[ -n "$new_ref" ]] || exit 1
[[ "$new_ref" != "$old_ref" ]] || exit 0
gh attestation verify "oci://$new_ref" --repo "$repo" --signer-workflow "$repo/.github/workflows/ci.yml" --source-ref refs/heads/main
# Test the exact candidate without host state or secrets.
docker run --rm --entrypoint python "$new_ref" -c 'from iam.web import gate_app, portal_app; import authlib, itsdangerous; print("imports OK")'
rollback() {
    echo '{"event":"deployment_rollback"}'
    IAM_IMAGE="$old_ref" docker compose up -d --wait --wait-timeout 90 --no-build portal gate
}
if ! IAM_IMAGE="$new_ref" docker compose up -d --wait --wait-timeout 90 --no-build portal gate; then
    rollback
    exit 1
fi
# Test a protected route and the portal from an operator-configured external
# probe when available; this file must be root-owned and executable.
if ! ./post-deploy-check.sh; then rollback; exit 1; fi
echo '{"event":"deployment_success"}'
