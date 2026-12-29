# Architecture and threat model

```mermaid
flowchart LR
  Browser -->|HTTPS| Traefik
  Traefik -->|Portal routes| Portal
  Portal -->|OIDC code + PKCE| IdP
  Portal -->|Atomic write| JSON[(state.json)]
  Traefik -->|ForwardAuth| Gate
  JSON -->|Read only| Gate
  Traefik -->|Only after 2xx + existing auth| Apps
  Portal --> Logs
  Gate --> Logs
  Traefik --> Logs
  Logs -.-> Wazuh
```

Separate portal and gate processes are deployed as two containers from one
image to keep the gate read-only and OIDC secrets out of it. Both share a
dedicated internal Docker network with Traefik. A distinct egress network
allows the portal to contact the fixed OIDC issuer. No Docker socket, no
host port mappings. Gate uses the actual socket peer and requires exactly
one canonical X-Forwarded-For value. Uvicorn proxy-header processing is off.
Trust the one configured Traefik IP, never an entire application bridge.
No CDN or additional forward proxy is supported by the default trust model.

## Request flow

1. Login on portal with configured issuer and app role. Identity comes from
   validated ID token. The IdP must enforce MFA through conditional access.
2. Session is HTTPS-only, host-only, SameSite=Lax, expiry capped at 15 minutes
   and bound to source IP. OAuth transient state and session claims are
   authenticated in a signed cookie during login; the authenticated session
   contains only an opaque identifier. Roles and identity are held in a bounded
   server-side memory store. No access/refresh tokens are persisted. Logout
   revokes the server-side session and clears the cookie, not IdP SSO.
   Restart invalidates all sessions; one portal worker is required.
3. Submit a duration button. Form includes CSRF token and exact Origin check.
   All eligible apps are covered by one grant. Additional IPs are optional.
4. Gate authorizes a request based on an unexpired exact IP grant and blocks.
   Explicit private LAN/VPN networks bypass the lease requirement, but still require readable valid state and must not be blocked.
5. A separate approval starts an additional-IP lease at approval time.
6. Revoke removes a grant immediately for new requests. Pruning on writes
   removes expired records; authorization never depends on a cleanup timer.

## State and limits

State is versioned JSON, stored on local disk, maximum 8 MiB, 10,000 records
per collection, 30 active grants/pending requests per user. Atomic rename,
fsync, restrictive mode, writer flock; readers see a complete snapshot.
No database. Single writer instance only. Never store on NFS, distributed
filesystem or scale horizontally. Missing or invalid state is not reset
automatically. Run init explicitly on a new volume. Time is UTC epoch seconds;
maintain reliable NTP. A bad host clock can affect leases.

Records: grants, pending, blocks and strikes. Stable OIDC subject (not
email or display name) is stored as actor ID. An IdP account with a current
session has role privileges until session expiry; existing IP grants retain
their configured TTL after logout or account removal unless revoked.

## Roles

* Access.User: grant own public source, request extra IPs, revoke own grants.
* Access.Approver: approve/reject another user's pending request.
* Access.Admin: grant any individual public IP immediately, approve another
  user's request, revoke grants and unblock.
* Access.Auditor: read-only visibility into state.

Multiple roles can be assigned. Approvers acting on their own applications
must also have Access.User; administrators act directly rather than
approving their own pending requests.

## Traffic policy

The portal must stay reachable without a grant. Public applications keep
their current access policy. Explicit protected routes run IAM ForwardAuth
before their existing authentication. Unknown hosts and unapproved routes
stay denied. Do not install a global allow catch-all. Existing app
authorization, VPN and firewall are separate layers. An IP grant can cover
multiple users sharing the same NAT address. IP blocks similarly affect a
shared NAT. Mitigate with short leases, independent app auth and audit.

## Limits

Initial alpha includes no multi-node replication, separate SIEM, forced
WebSocket disconnect, automated OIDC account revocation, approval
notification or externally verified deployment probe. Each is a potential
future enhancement. Audit retention is managed by the operator.
