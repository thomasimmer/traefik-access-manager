# Traefik Access Manager

Temporary IP-based access for self-hosted applications behind Traefik.
An independent open-source project, not affiliated with Traefik Labs. A self-hosted just-in-time network access gate using OIDC and
JSON. No Traefik plugin, Docker socket, SQL database or client VPN required
for HTTP applications.

**Status:** 0.1.0-alpha, evaluation only. Do not expose production systems
until the image, OIDC integration, Traefik source IP handling and fail-closed
routing have passed the acceptance checklist.

## What it does

* OIDC authorization code flow with PKCE, nonce and state through Authlib.
* Six direct POST buttons: 10 min, 30 min, 1 h, 2 h, 4 h, 8 h.
* Automatic source address detection; global scope across configured JIT HTTP
  routes. There is no app selector.
* Up to five additional individual public IPv4/IPv6 addresses. Admin grants
  these immediately; ordinary users need independent approval.
* Additional requests expire after 24 hours; the access duration begins at
  approval. Admins can revoke grants and unblock identities.
* Non-host CIDRs, including /8, cause a 15-minute block of the authenticated
  actor and their actual source IP, and revoke their grants. Repeated abuse
  within 24 hours blocks for 24 hours. The submitted victim address is never
  blocked just because it was entered.
* Atomic JSON storage and per-request expiry. Fail closed if state is absent
  or invalid. Optional explicit LAN/VPN bypass.
* JSON audit events written to container stdout/stderr for central logging.

An IP address is **not** a user credential. All applications must retain their
own authorization or OIDC middleware. IP access does not grant SSH, raw TCP,
direct host ports or VPN access. Connections already established (e.g.
WebSockets) are not forcibly terminated at expiration.

## Architecture

One image, two least-privilege services. Portal has a writeable state
volume, OIDC secrets and controlled outbound connectivity; gate has the
same state volume read-only, no secrets and no external connectivity.
Both listen only on internal Docker networks. Traefik is the sole trusted
forwarder and uses ForwardAuth for every configured protected request.
See [architecture](docs/architecture.md), [operations](docs/operations.md),
[security](SECURITY.md).

## Local development

Requires Python 3.13 on Linux, Docker and Compose for full integration tests.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m unittest discover -s tests -v
docker build --pull -t iam:test .
bash tests/traefik-e2e.sh iam:test
```

Run the E2E test only on an isolated machine. It creates temporary Docker
networks and tests an actual Traefik instance. Real OIDC still requires a
tenant and a staging deployment.

## Installation

See [operations](docs/operations.md). Configuration examples use reserved
example domains, never real customer names or passwords.

## License

Apache License 2.0. Contributions welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
