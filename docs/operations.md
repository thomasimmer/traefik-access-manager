# Operations and rollout

## 1. Publish repository and bootstrap CI

Create a public GitHub repository, default branch main. Enable branch
protection requiring the CI test job and require PRs, restrict bypass,
enable secret scanning and Dependabot. Workflow files use commit SHA pins.
The publication job is enabled for main after all tests and scanning succeed.
Set repository variable PUBLISH_ENABLED=false to pause promotions. The Trivy
scanner is pinned to an upstream release digest and must be reviewed on updates.
CI builds, runs unit/HTTP and live Traefik E2E tests, scans HIGH/CRITICAL
vulnerabilities (including unfixed), generates an SBOM, pushes an immutable
build tag, attests the digest, then promotes latest. The SBOM is retained in
the workflow artifact. A scheduled build refreshes base/transitive packages.
Explicit top-level dependency versions are pinned; transitive dependencies
are not fully locked in this alpha. The exact scanned image is passed to a
separate publishing job; it is not rebuilt. New GHCR packages may initially
be private: set package visibility to public if necessary, and verify an
anonymous pull before advertising it.

Optional DEPENDENCY_AUTOMERGE=true queues single-package semver patch
updates from Dependabot, only after mandatory branch rules are enabled.
Minor/major and changes to Dockerfile/workflow dependencies require review.
Scheduled release builds cover merges that do not trigger push workflows.

## 2. OIDC

Use a tenant-specific OIDC issuer (never a common/multi-tenant endpoint
unless explicitly designed and reviewed), confidential web app registration,
exact callback PUBLIC_ORIGIN + /callback, and assign the app roles
listed in architecture.md. Require assignment and enforce MFA for all
assigned users through IdP policy. The app does not independently prove MFA
from an optional token claim. Validate issuer, audience, nonce and signature
through the OIDC client library. No implicit flow or wildcard redirect URIs.
Use a dedicated application registration and rotate its secret.

## 3. Network and initial installation

Choose a free dedicated Docker subnet (check existing routes first); set
ACCESS_NETWORK, ACCESS_SUBNET and TRAEFIK_IP in your private .env. Create an
internal network with the configured subnet:

```bash
docker network create --internal --subnet "$ACCESS_SUBNET" "$ACCESS_NETWORK"
```

The shell variables above must be loaded from your trusted installation
configuration. Add this external network to the Traefik compose file, with a
stable ipv4_address matching TRAEFIK_IP. Keep existing Traefik networks and socket proxy.
Do not attach any unrelated application to iam-access. Do not enable
forwardedHeaders.insecure or proxyProtocol.insecure. For direct Internet
NAT, leave forwardedHeaders.trustedIPs empty. Confirm the actual WAN source
is preserved by the router and Traefik. Remove the obsolete insecure
entrypoints. Restrict other host ports to LAN/VPN independently.

Copy deploy/ to your installation directory. Copy .env.example to .env,
fill in actual settings. Set BYPASS_CIDRS only to verified LAN/VPN client
ranges, or leave empty; do not use Docker bridges as bypass ranges.
Set the secret-file paths in .env (not secret values). Use the same UID for
secret readers (10001) and rely on restrictive host permissions:

```bash
umask 077
mkdir -p secrets
openssl rand -hex 48 > secrets/session_secret
# Create secrets/oidc_client_secret securely on the host using an editor.
sudo chown 10001:10001 secrets/session_secret secrets/oidc_client_secret
sudo chmod 0400 secrets/session_secret secrets/oidc_client_secret
docker compose config --quiet
docker compose pull
docker compose run --rm --no-deps portal init
docker compose up -d --wait
```

Before running the initialization commands, verify the exact image digest
from the registry and set IAM_IMAGE in .env to that digest for the initial
deployment. Run the following with IMAGE_REF and REPOSITORY set to the
verified package reference and its GitHub owner/repository:

```bash
gh attestation verify "oci://$IMAGE_REF" \
  --repo "$REPOSITORY" \
  --signer-workflow "$REPOSITORY/.github/workflows/ci.yml" \
  --source-ref refs/heads/main
```

The update script is for an already installed deployment. Do not initialize an
existing missing/corrupt state volume blindly: investigate or restore
an explicitly trusted backup. Keep time synchronised.

## 4. Traefik integration

Use traefik.dynamic.example.yml as an example, not a replacement for the
existing configuration. It uses Traefik file-provider Go templates. Pass only
the portal host, entrypoint, cert resolver, priority, aliases and port values
from .env to Traefik. Do not share secret values or paths with Traefik.
IAM_PORTAL_HOST must match the host in PUBLIC_ORIGIN. Use only real configured host rules/service names.
The portal rule must outrank the external deny router and must not use the
JIT middleware; no generic public fallback. Apply iam-jit to explicitly
selected existing private HTTP routers; for global grant scope, attach the
same middleware to all intended JIT-protected applications. If an existing
high-priority deny catches external clients, the specific JIT routers must
outrank it. Replace LAN-only chain components only on those routers, retain
OAuth/native authorization and appropriate callback routes. Keep all
currently public routes unchanged unless intentionally changing policy.
The gateway has no public route, including health endpoints.

## 5. Acceptance (required before external exposure)

* Portal reachable without a lease; OIDC issuer/audience/signature/nonce
  negative tests; wrong tenant, missing role, failed MFA and expired
  sessions rejected; real users with each app role tested.
* From mobile data, check observed source IP, deny before grant, all
  intended apps accessible after grant, deny after expiry/revocation.
* Test fixed IP forwarding and spoofed X-Forwarded-For, Forwarded headers,
  duplicate headers, IPv6 and NAT/hairpin from independent clients. Confirm
  proxy requests contain a single authentic source address.
* Non-admin extras require approval, Admin extras immediate; no self
  approval; malformed and broad network requests rejected; actual source
  blocked, not submitted IP. Verify shared NAT behaviour.
* Stop authorization gate, corrupt a disposable state copy, confirm newly
  initiated protected requests are denied. Test unregistered hosts and
  direct host ports separately. Keep OpenVPN as break-glass.
* Confirm every backend still requires its own authorization and establish
  a Wazuh/central log retention policy. Avoid recording OAuth callback code
  and query strings in reverse proxy logs.

## 6. Updates

Install gh CLI with support for OCI attestation verification, Docker and
flock on the server. After initial verification, use update.sh manually,
then install the generic systemd service and timer templates. From the
installation directory, run:

```bash
sudo cp iam-update@.service iam-update@.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now "iam-update@$(systemd-escape --path "$PWD").timer"
```

The timer uses the installation directory as its instance, without a fixed
host filesystem path. It pulls
latest, verifies GH build provenance against the configured repository and
workflow on main, tests imports, updates only portal/gate, health-checks and
rolls back to prior image digest if needed. After success it atomically
records the verified digest in .env so later Compose restarts cannot
silently install an unverified floating tag. Do not enable Watchtower for
these two services; add com.centurylinklabs.watchtower.enable=false labels
if Watchtower is present. Configure a trusted root-owned post-deploy-check.sh
with your own independent external smoke probes. Updates refuse to start
without this configured executable. Probe both allowed and denied traffic
through the actual public reverse proxy from an independent vantage point. Schema changes require separate reviewed
migration and rollback strategy; this alpha supports schema version 1 only.

Keep the deployment files and update script under root control. Use systemd
journal logs for update events. Backup the state atomically (copy state.json
after opening it, not a live editor), encrypt and restrict access. Restored
grants can reappear if still within their TTL; prefer restoring a reviewed
empty state in incident recovery.

## 7. Wazuh

Collect Docker JSON audit messages from the portal and gate, Traefik access
and error logs, OIDC audit/MFA events from IdP, and systemd deployment logs.
Docker's json-file envelope contains JSON in the log field; configure a
decoder to parse both layers or forward via an approved collector.
Suggested alerts: abuse_network high, untrusted_forwarding medium (aggregate
to avoid noise), state_unavailable high, login_denied threshold, grant_created
and approve audit, deployment_rollback high. No Wazuh integration is
preinstalled. Limit IP/subject retention and restrict access to logs.
