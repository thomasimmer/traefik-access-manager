"""HTTP boundary. The gate has no login routes and no write access."""
import html
import ipaddress
import logging
import os
import secrets
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from .sessions import Sessions
from .policy import DURATIONS, ROLES, Denied, InvalidAddress, Store, address, audit

logging.basicConfig(level=logging.INFO, format="%(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


def source_ip(request, proxy):
    if not request.client or address(request.client.host) != proxy:
        raise Denied("Untrusted peer")
    values = request.headers.getlist("x-forwarded-for")
    if len(values) != 1 or "," in values[0] or "/" in values[0]:
        raise Denied("Ambiguous forwarding")
    return address(values[0].strip())


def base_app():
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def headers(request, call_next):
        response = await call_next(request)
        response.headers.update({
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        })
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response
    return app


def gate_app(store, proxy, local=()):
    app = base_app()
    networks = tuple(ipaddress.ip_network(net, strict=True) for net in local)
    allowed_local = tuple(ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))
    if any(not any(n.version == a.version and n.subnet_of(a) for a in allowed_local) for n in networks):
        raise ValueError("Bypass ranges must be explicit private or VPN networks")

    @app.get("/healthz")
    async def health():
        try:
            await run_in_threadpool(store.read)
            return Response(status_code=204)
        except (OSError, ValueError):
            return Response(status_code=503)

    @app.get("/authorize")
    async def authorize(request: Request):
        try:
            ip = source_ip(request, proxy)
        except (InvalidAddress, Denied):
            audit("untrusted_forwarding")
            return Response(status_code=403)
        try:
            addr = ipaddress.ip_address(ip)
            bypass = any(addr in net for net in networks)
            if await run_in_threadpool(store.authorize, ip, bypass):
                return Response(status_code=204)
            return Response("Access not granted. Open the access portal.", status_code=403)
        except (OSError, ValueError):
            audit("state_unavailable")
            return Response(status_code=503)
    return app


CSS = """
:root{font:16px/1.55 system-ui,sans-serif;color:#dce7f3;background:#0b1422;color-scheme:dark}
*{box-sizing:border-box}body{margin:0}a{color:#93c5fd}
main{max-width:1050px;margin:auto;padding:32px 24px 60px}
header{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:28px;flex-wrap:wrap}
.brand{font-size:1rem;font-weight:750;letter-spacing:.01em;color:#f8fafc}
.mark{display:inline-grid;place-items:center;background:#22c6a5;color:#09201d;border-radius:10px;width:34px;height:34px;margin-right:10px;font-weight:900}
h1{font-size:clamp(1.8rem,4vw,2.65rem);line-height:1.15;margin:0 0 10px;color:#f8fafc}
h2{font-size:1.1rem;margin:0 0 16px;color:#f8fafc}
p{margin:8px 0 16px}small,.muted{color:#9fb1c6}.eyebrow{color:#94a3b8;font-size:.78rem;text-transform:uppercase;letter-spacing:.08em;font-weight:700}
section{background:#142134;border:1px solid #283b50;border-radius:16px;padding:24px;margin:16px 0;min-width:0}
.hero{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:24px;align-items:center}
.ip{font-size:clamp(1.45rem,4vw,2.2rem);font-variant-numeric:tabular-nums;font-weight:730;overflow-wrap:anywhere}
.status{display:inline-flex;align-items:center;gap:7px;border-radius:99px;background:#29394d;padding:7px 12px;font-size:.85rem;font-weight:700}
.status.ok{color:#92f5d8;background:#143d36}.status.danger{background:#4b2633;color:#ffb8c5}
label{display:block;font-weight:650;margin-bottom:8px}
textarea{display:block;width:100%;padding:12px;border:1px solid #42546a;border-radius:9px;background:#0e1929;color:#fff;font:inherit;resize:vertical}
button,a.login{display:inline-flex;align-items:center;justify-content:center;border:1px solid transparent;border-radius:10px;background:#22c6a5;color:#071d19;font:inherit;font-weight:700;padding:12px 16px;cursor:pointer;text-decoration:none}
button:hover,a.login:hover{filter:brightness(1.13)}button:focus-visible,a:focus-visible,textarea:focus-visible{outline:3px solid #93c5fd;outline-offset:3px}
.buttons{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:10px;margin:18px 0 8px}.buttons button{min-height:58px;font-size:1.05rem}
.row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;border-top:1px solid #2c4055;padding:14px 0}
.row:first-of-type{border-top:0}.row span{overflow-wrap:anywhere}.actions{display:flex;gap:8px;flex-wrap:wrap}
button.danger{background:#50303c;color:#ffd0d7;border-color:#724052}.secondary{background:#25364b;color:#e0eaf5;border-color:#3b4c63}
.notice{color:#9de8d6}.error{color:#ffb8c5}.login-panel{max-width:520px;margin:12vh auto 0;padding:36px}
.footer{color:#9fb1c6;font-size:.85rem;margin-top:24px}
@media(max-width:760px){.buttons{grid-template-columns:repeat(3,minmax(0,1fr))}.hero{grid-template-columns:1fr}.hero .status{justify-self:start}}
@media(max-width:420px){main{padding:20px 12px}.buttons{grid-template-columns:repeat(2,minmax(0,1fr))}section{padding:18px}}
"""


def esc(value):
    return html.escape(str(value), quote=True)


def layout(body, status=200, top=""):
    return HTMLResponse('<!doctype html><html lang="en"><head><meta charset="utf-8">'
                        '<meta name="viewport" content="width=device-width,initial-scale=1">'
                        '<title>Traefik Access Manager</title><link rel="stylesheet" href="/style.css"></head>'
                        '<body><main><header><div class="brand"><span class="mark" aria-hidden="true">T</span>'
                        'Traefik Access Manager</div>' + top + '</header>' + body +
                        '<footer class="footer">IP access complements application authentication.</footer></main></body></html>',
                        status_code=status, headers={"Referrer-Policy": "same-origin"})


def read_secret(name):
    value = Path(os.environ[name + "_FILE"]).read_text().strip()
    if not value:
        raise ValueError("Empty secret")
    return value


def portal_app(store, proxy, origin, issuer, client_id, client_secret, session_key,
               session_seconds=900, role_claim_name="roles", role_mapping=None):
    from authlib.integrations.starlette_client import OAuth
    from starlette.middleware.sessions import SessionMiddleware

    for url in (origin, issuer):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.query or parts.fragment:
            raise ValueError("HTTPS origin and fixed issuer required")
    if urlsplit(origin).path not in ("", "/") or len(session_key) < 32:
        raise ValueError("Invalid origin or session secret")
    origin = origin.rstrip("/")
    issuer = issuer.rstrip("/")
    if not 60 <= session_seconds <= 900:
        raise ValueError("Session duration must be between 60 and 900 seconds")
    role_mapping = role_mapping or {r: r for r in ROLES}
    if set(role_mapping.values()) != ROLES or len(role_mapping) != len(ROLES):
        raise ValueError("Invalid role mapping")
    app = base_app()
    sessions = Sessions(clock=store.clock)
    app.state.sessions = sessions
    app.add_middleware(SessionMiddleware, secret_key=session_key,
                       session_cookie="__Host-iam", max_age=session_seconds, https_only=True, same_site="lax")
    oauth = OAuth()
    oauth.register(name="oidc", client_id=client_id, client_secret=client_secret,
                   server_metadata_url=issuer + "/.well-known/openid-configuration",
                   client_kwargs={"scope": "openid profile", "code_challenge_method": "S256"})

    @app.middleware("http")
    async def trusted_proxy(request, call_next):
        if request.url.path == "/healthz":
            return await call_next(request)
        try:
            request.state.source = source_ip(request, proxy)
            if request.headers.getlist("host") != [urlsplit(origin).netloc]:
                raise Denied("Unexpected host")
        except (Denied, InvalidAddress):
            return Response(status_code=403)
        return await call_next(request)

    def identity(request):
        user = sessions.get(request.session.get("sid"), request.state.source)
        if user is None and "sid" in request.session:
            request.session.clear()
        return user

    def csrf(request, params, user):
        if request.headers.getlist("origin") != [origin]:
            raise Denied("Invalid form origin", code="origin_mismatch")
        if not secrets.compare_digest(params.get("csrf", "").encode("utf-8"), user["csrf"].encode("utf-8")):
            raise Denied("Invalid form token", code="csrf_invalid")

    async def form(request):
        if request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
            raise Denied("Invalid form encoding", code="invalid_form")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 4096:
                raise Denied("Form too large", code="invalid_form")
        try:
            fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=8)
        except (UnicodeError, ValueError) as exc:
            raise Denied("Invalid form data", code="invalid_form") from exc
        if any(len(v) != 1 for v in fields.values()):
            raise Denied("Duplicate form field", code="invalid_form")
        return {k: v[0] for k, v in fields.items()}

    @app.get("/healthz")
    async def health():
        try:
            await run_in_threadpool(store.read)
            return Response(status_code=204)
        except (OSError, ValueError):
            return Response(status_code=503)

    @app.get("/style.css")
    async def style():
        return Response(CSS, media_type="text/css")

    @app.get("/login")
    async def login(request: Request):
        sessions.revoke(request.session.get("sid"))
        request.session.clear()
        request.session["login_ip"] = request.state.source
        try:
            return await oauth.oidc.authorize_redirect(request, origin + "/callback", nonce=secrets.token_urlsafe(32))
        except Exception:
            request.session.clear()
            audit("login_unavailable", source_ip=request.state.source)
            return layout('<section><h2>Sign-in unavailable</h2><p>Try again later.</p></section>', 503)

    @app.get("/callback")
    async def callback(request: Request):
        try:
            if request.session.get("login_ip") != request.state.source:
                raise Denied("Login source changed")
            token = await oauth.oidc.authorize_access_token(request)
            info = token["userinfo"]
            if info.get("iss") != issuer or not info.get("sub") or type(info.get("exp")) is not int:
                raise Denied("Invalid identity")
            role_claim = info.get(role_claim_name, [])
            if not isinstance(role_claim, list) or not all(isinstance(r, str) for r in role_claim):
                raise Denied("Invalid role claim")
            roles = sorted({role_mapping[r] for r in role_claim if r in role_mapping})
            if not roles:
                raise Denied("Role required")
            uid = str(info["sub"])
            if not 0 < len(uid) <= 256:
                raise Denied("Invalid subject")
            expiry = min(store.now() + session_seconds, info["exp"])
            if expiry <= store.now():
                raise Denied("Expired identity")
            request.session.clear()
            request.session["sid"] = sessions.issue({"id": uid, "roles": roles, "expires": expiry,
                                       "ip": request.state.source, "csrf": secrets.token_urlsafe(32)})
            audit("login", actor=uid, source_ip=request.state.source)
            return RedirectResponse("/", status_code=303)
        except Exception:
            request.session.clear()
            audit("login_denied", source_ip=request.state.source)
            return HTMLResponse("Login failed or role missing.", status_code=403)

    @app.get("/")
    async def index(request: Request):
        user = identity(request)
        if not user:
            return layout('<section class="login-panel"><p class="eyebrow">Temporary access</p>'
                          '<h1>Access your applications</h1><p class="muted">Sign in with your organisation identity to grant temporary access from your public IP address.</p>'
                          '<a class="login" href="/login">Sign in with your identity provider</a></section>')
        try:
            state = await run_in_threadpool(store.read)
        except (OSError, ValueError):
            return layout('<section><h2>State unavailable</h2><p>Access requests cannot be processed.</p></section>', 503)
        roles, ip, uid = set(user["roles"]), request.state.source, user["id"]
        now = store.now()
        blocked = store.blocked(state, ip, uid, now)
        granted = any(r["ip"] == ip and not store.blocked(state, ip, r["user"], now)
                      for r in store.active(state["grants"], now))
        label, cls = ("Blocked", "danger") if blocked else (("IP grant active", "ok") if granted else ("No active IP grant", ""))
        csrf_input = f'<input type="hidden" name="csrf" value="{esc(user["csrf"])}">'
        top = f'<form method="post" action="/logout">{csrf_input}<button class="secondary">Sign out</button></form>'
        body = ('<h1>Temporary access</h1><p class="muted">Access to all JIT-protected applications</p>'
                f'<section class="hero"><div><div class="eyebrow">Detected source IP</div><div class="ip">{esc(ip)}</div>'
                f'<small>{esc(" · ".join(sorted(roles)))}</small></div><span class="status {cls}">{label}</span></section>')
        if blocked:
            body += '<section><p class="error">Access requests are temporarily blocked. Contact an administrator if needed.</p></section>'
        elif roles & {"Access.User", "Access.Admin"}:
            body += ('<section><h2>Grant access</h2><form method="post" action="/grant">' + csrf_input +
                     '<label for="extra">Additional public IPs <small>(optional)</small></label>'
                     '<textarea id="extra" name="extra" rows="3" maxlength="405" placeholder="One individual IPv4 or IPv6 address per line"></textarea>'
                     '<p class="muted">Max. 5 additional IPs. '
                     + ('Administrator: additional IPs are granted immediately.' if "Access.Admin" in roles else 'Additional IPs require independent approval.')
                     + '</p><div class="buttons" aria-label="Choose access duration">')
            for minutes in DURATIONS:
                label = f"{minutes} min" if minutes < 60 else f"{minutes // 60} h"
                body += f'<button name="minutes" value="{minutes}" type="submit">{label}</button>'
            body += '</div><small>Selecting a duration submits the request immediately.</small></form></section>'
        headings = {"grants": "Active grants", "pending": "Pending approvals", "blocks": "Active blocks"}
        for kind in ("grants", "pending", "blocks"):
            rows = store.active(state[kind], now)
            body += f'<section><h2>{headings[kind]}</h2>'
            shown = 0
            for row in sorted(rows, key=lambda r: r["expires"]):
                admin = "Access.Admin" in roles
                approver = "Access.Approver" in roles
                if row["user"] != uid and not (admin or "Access.Auditor" in roles or (kind == "pending" and approver)):
                    continue
                shown += 1
                remaining = max(0, row["expires"] - now)
                when = f"{remaining // 3600} h {(remaining % 3600) // 60} min" if remaining >= 3600 else f"{(remaining + 59) // 60} min"
                body += f'<div class="row"><span><strong>{esc(row["ip"])}</strong> <small> · {when} remaining</small>'
                if kind == "pending":
                    body += f'<small> · Requested duration: {row["minutes"]} min</small>'
                if row["user"] != uid:
                    body += f'<small> · Subject: {esc(row["user"])}</small>'
                body += '</span>'
                actions = []
                if not blocked:
                    if kind == "grants" and (admin or ("Access.User" in roles and row["user"] == uid)):
                        actions = ["revoke"]
                    elif kind == "pending":
                        if row["user"] != uid and (admin or approver):
                            actions = ["approve", "reject"]
                        elif row["user"] == uid and (admin or "Access.User" in roles):
                            actions = ["cancel"]
                    elif kind == "blocks" and admin:
                        actions = ["unblock"]
                if actions:
                    body += f'<form class="actions" method="post" action="/action">{csrf_input}<input type="hidden" name="id" value="{esc(row["id"])}">'
                    for action in actions:
                        css = "danger" if action in ("revoke", "cancel", "reject") else ""
                        body += f'<button class="{css}" name="action" value="{action}">{action.title()}</button>'
                    body += '</form>'
                body += '</div>'
            if not shown:
                body += '<p class="muted">None.</p>'
            body += '</section>'
        body += '<a href="/">Refresh status</a>'
        return layout(body, top=top)

    error_messages = {
        "request_denied": "This request could not be completed. Return to the portal and try again.",
        "session_expired": "Your session expired or your network changed. Sign in again.",
        "origin_mismatch": "The browser did not provide a valid same-site origin. Reload the portal and try again.",
        "csrf_invalid": "The form is no longer valid. Reload the portal or sign in again.",
        "invalid_form": "The request format is invalid. Reload the portal and try again.",
        "invalid_address": "Enter only valid individual public IPv4 or IPv6 addresses.",
        "no_public_address": "No public IP address is available to grant. Use a public network or enter an individual public IP.",
        "broad_network_blocked": "Network ranges are not permitted. Access is temporarily blocked.",
        "account_blocked": "Access requests are temporarily blocked. Contact an administrator if needed.",
        "insufficient_permissions": "You do not have permission for this action.",
        "invalid_duration": "Select one of the available access durations.",
        "too_many_addresses": "Enter no more than five additional addresses.",
        "target_unavailable": "The requested address or approval is unavailable.",
        "record_limit": "The maximum number of active records has been reached.",
        "invalid_action": "This action is not available.",
        "record_unavailable": "This record is no longer available. Refresh the portal.",
        "self_approval": "An independent approver must approve this request.",
        "state_unavailable": "Access requests are temporarily unavailable. Try again later."
    }

    def error_page(code, status=403):
        code = code if code in error_messages else "request_denied"
        return layout('<section><h2>Request rejected</h2><p class="error">' + esc(error_messages[code])
                      + '</p><p class="muted">Error code: ' + esc(code)
                      + '</p><a href="/">Return to access portal</a></section>', status)

    @app.post("/grant")
    @app.post("/action")
    @app.post("/logout")
    async def mutate(request: Request):
        user = identity(request)
        if not user:
            audit("request_denied", reason="session_expired", source_ip=request.state.source)
            return error_page("session_expired", 401)
        try:
            params = await form(request)
            csrf(request, params, user)
            if request.url.path == "/logout":
                sessions.revoke(request.session.get("sid"))
                request.session.clear()
            elif request.url.path == "/grant":
                extra = [x.strip() for x in params.get("extra", "").splitlines() if x.strip()]
                try:
                    minutes = int(params.get("minutes", ""))
                except ValueError as exc:
                    raise Denied("Invalid duration", code="invalid_duration") from exc
                await run_in_threadpool(store.submit, user["id"], user["roles"],
                                        request.state.source, minutes, extra)
            else:
                await run_in_threadpool(store.action, user["id"], user["roles"], request.state.source,
                                        params.get("action"), params.get("id"))
            return RedirectResponse("/", status_code=303)
        except (Denied, InvalidAddress) as exc:
            code = exc.code if exc.code in error_messages else "request_denied"
            audit("request_denied", actor=user["id"], source_ip=request.state.source, reason=code)
            return error_page(code)
        except (OSError, ValueError):
            audit("state_unavailable", reason="state_unavailable")
            return error_page("state_unavailable", 503)
    return app


def from_env():
    store = Store(os.environ.get("STATE_FILE", "/data/state.json"))
    proxy = address(os.environ["TRUSTED_PROXY_IP"])
    if os.environ["MODE"] == "gate":
        return gate_app(store, proxy, os.environ.get("BYPASS_CIDRS", "").split())
    if os.environ["MODE"] != "portal":
        raise ValueError("Unknown mode")
    mapping = {os.environ.get("OIDC_ROLE_" + role.split(".")[1].upper(), role): role for role in ROLES}
    return portal_app(store, proxy, os.environ["PUBLIC_ORIGIN"], os.environ["OIDC_ISSUER"],
                      os.environ["OIDC_CLIENT_ID"], read_secret("OIDC_CLIENT_SECRET"),
                      read_secret("SESSION_SECRET"), int(os.environ.get("SESSION_SECONDS", "900")),
                      os.environ.get("OIDC_ROLE_CLAIM", "roles"), mapping)
