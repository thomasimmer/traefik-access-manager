# Security review (0.2.0-alpha)

This is a source and integration review, not an independent penetration test.
Production release requires the deployment acceptance checklist.

| Finding | Severity | Resolution |
| --- | --- | --- |
| Signed session claims replay until expiry after logout | High | Opaque random session ID; bounded server memory; logout revokes; source binding and expiry retained |
| Private bypass succeeded even with corrupt state or an active address block | High | Every gate decision reads/validates state and checks address block before bypass |
| Same-account role downgrade allowed own revoke/cancel through API | Medium | Explicit mutation role requirement |
| Duplicate JSON keys could be silently overwritten | Medium | Strict duplicate-key rejection |
| Cookie origin and form token ambiguity | Medium | Exact Host, unique Origin, constant-time byte comparison |
| Publish job rebuilt after tests and carried scanner with elevated credentials | High | Exact tested and scanned archive passed to separate publishing job |
| Deployment restart could reuse floating tag | Medium | Persist verified digest in private .env after health/probe success |
| Installation-specific defaults and local paths | Medium | Deployment values supplied via private .env, no personal data in public repository |

## Remaining risks and deployment obligations

* Trust depends on a dedicated Traefik network, authentic socket peer and
  sanitised forwarding headers; verify both Internet and LAN paths.
* IP grants are shared across users behind NAT; backend authentication remains
  mandatory. Existing connections cannot be forcibly closed by ForwardAuth.
* Session role changes take effect at next sign-in or expiration. Logout
  revokes the login, not any independent time-limited IP grants.
* The default OIDC claim mappings must match your issuer. MFA is enforced at
  the identity provider; real identity-provider acceptance is still required.
* Local JSON is a single-node administrative trust boundary; protect its
  volume and the host clock. Portal has write access, gate is read-only.
* Security scanning cannot prove absence of vulnerabilities, and a real external
  penetration test is not included. Do not expose the portal before validation.
