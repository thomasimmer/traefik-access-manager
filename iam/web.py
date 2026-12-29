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
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        })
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
            addr = ipaddress.ip_address(ip)
            if any(addr in net for net in networks):
                return Response(status_code=204)
            if await run_in_threadpool(store.authorize, ip):
                return Response(status_code=204)
            return Response("Access not granted. Open the access portal.", status_code=403)
        except (InvalidAddress, Denied):
            audit("untrusted_forwarding")
            return Response(status_code=403)
        except (OSError, ValueError):
            audit("state_unavailable")
            return Response(status_code=503)
    return app


CSS = """
:root{font:16px system-ui,sans-serif;color:#14233c;background:#edf2f7}
body{max-width:870px;margin:40px auto;padding:0 18px}h1{font-size:2rem}
section{background:#fff;border:1px solid #dce4ed;border-radius:14px;padding:22px;margin:18px 0}
p{line-height:1.5}small{color:#475569}textarea{width:100%;box-sizing:border-box;padding:10px;border:1px solid #94a3b8;border-radius:8px;font:inherit}
button,a.login{border:0;border-radius:8px;background:#075985;color:white;font:inherit;font-weight:600;padding:12px 16px;cursor:pointer;text-decoration:none}
.buttons{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:9px;margin-top:16px}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;border-top:1px solid #e2e8f0;padding:12px 0}
.danger{background:#9f1239}.secondary{background:#475569}.notice{color:#075985}
@media(max-width:480px){.buttons{grid-template-columns:repeat(2,minmax(0,1fr))}body{margin:18px auto}}
"""


def esc(value):
    return html.escape(str(value), quote=True)


def layout(body):
    return HTMLResponse('<!doctype html><html lang="en"><meta charset="utf-8">'
                        '<meta name="viewport" content="width=device-width,initial-scale=1">'
                        '<title>Traefik Access Manager</title><link rel="stylesheet" href="/style.css">'
                        '<main><h1>Traefik Access Manager</h1>' + body + '</main></html>')


def read_secret(name):
    value = Path(os.environ[name + "_FILE"]).read_text().strip()
    if not value:
        raise ValueError("Empty secret")
    return value


def portal_app(store, proxy, origin, issuer, client_id, client_secret, session_key):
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
    app = base_app()
    app.add_middleware(SessionMiddleware, secret_key=session_key,
                       session_cookie="__Host-iam", max_age=900, https_only=True, same_site="lax")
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
        except (Denied, InvalidAddress):
            return Response(status_code=403)
        return await call_next(request)

    def identity(request):
        user = request.session.get("user")
        if not user or user["expires"] <= store.now() or user["ip"] != request.state.source:
            request.session.clear()
            return None
        return user

    def csrf(request, params, user):
        if (request.headers.get("origin") != origin or
                not secrets.compare_digest(params.get("csrf", ""), user["csrf"])):
            raise Denied("Invalid form origin or token")

    async def form(request):
        if request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
            raise Denied("Invalid form encoding")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 4096:
                raise Denied("Form too large")
        fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=8)
        if any(len(v) != 1 for v in fields.values()):
            raise Denied("Duplicate form field")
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
        request.session.clear()
        request.session["login_ip"] = request.state.source
        return await oauth.oidc.authorize_redirect(request, origin + "/callback", nonce=secrets.token_urlsafe(32))

    @app.get("/callback")
    async def callback(request: Request):
        try:
            if request.session.get("login_ip") != request.state.source:
                raise Denied("Login source changed")
            token = await oauth.oidc.authorize_access_token(request)
            info = token["userinfo"]
            if info.get("iss") != issuer or not info.get("sub") or type(info.get("exp")) is not int:
                raise Denied("Invalid identity")
            role_claim = info.get("roles", [])
            if not isinstance(role_claim, list) or not all(isinstance(r, str) for r in role_claim):
                raise Denied("Invalid role claim")
            roles = sorted(ROLES.intersection(role_claim))
            if not roles:
                raise Denied("Role required")
            uid = str(info["sub"])
            if not 0 < len(uid) <= 256:
                raise Denied("Invalid subject")
            expiry = min(store.now() + 900, info["exp"])
            if expiry <= store.now():
                raise Denied("Expired identity")
            request.session.clear()
            request.session["user"] = {"id": uid, "roles": roles, "expires": expiry,
                                       "ip": request.state.source, "csrf": secrets.token_urlsafe(32)}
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
            return layout('<section><p>Sign in with your organisation identity to enable temporary access.</p>'
                          '<a class="login" href="/login">Sign in</a></section>')
        try:
            state = await run_in_threadpool(store.read)
        except (OSError, ValueError):
            return HTMLResponse("State unavailable.", status_code=503)
        roles = set(user["roles"])
        ip = request.state.source
        uid = user["id"]
        csrf_input = f'<input type="hidden" name="csrf" value="{esc(user["csrf"])}">'
        body = f'<section><small>Detected source IP</small><h2>{esc(ip)}</h2><p>Roles: {esc(", ".join(sorted(roles)))}</p>'
        if store.blocked(state, ip, uid):
            body += '<p class="danger">Access requests temporarily blocked.</p>'
        elif roles & {"Access.User", "Access.Admin"}:
            body += ('<form method="post" action="/grant">' + csrf_input +
                     '<label for="extra">Additional public IPs (optional, one per line, max. 5)</label>'
                     '<textarea id="extra" name="extra" rows="3" maxlength="405" placeholder="Optional"></textarea>'
                     '<p><small>All protected applications. Additional IPs '
                     + ('are granted immediately.' if "Access.Admin" in roles else 'require approval.') + '</small></p><div class="buttons">')
            for minutes in DURATIONS:
                label = f"{minutes} min" if minutes < 60 else f"{minutes // 60} h"
                body += f'<button name="minutes" value="{minutes}" type="submit">{label}</button>'
            body += '</div></form>'
        body += '</section>'
        for kind in ("grants", "pending", "blocks"):
            rows = store.active(state[kind], store.now())
            body += f'<section><h2>{esc(kind.title())}</h2>'
            shown = 0
            for row in rows:
                admin = "Access.Admin" in roles
                approver = "Access.Approver" in roles
                if row["user"] != uid and not (admin or "Access.Auditor" in roles or (kind == "pending" and approver)):
                    continue
                shown += 1
                remaining = max(0, row["expires"] - store.now())
                body += f'<div class="row"><span>{esc(row["ip"])} · {remaining // 60} min remaining</span>'
                actions = []
                if kind == "grants" and (admin or row["user"] == uid):
                    actions = ["revoke"]
                elif kind == "pending":
                    if row["user"] != uid and (admin or approver):
                        actions = ["approve", "reject"]
                    elif row["user"] == uid:
                        actions = ["cancel"]
                elif kind == "blocks" and admin:
                    actions = ["unblock"]
                if actions:
                    body += f'<form method="post" action="/action">{csrf_input}<input type="hidden" name="id" value="{esc(row["id"])}">'
                    for action in actions:
                        body += f'<button name="action" value="{action}">{action.title()}</button> '
                    body += '</form>'
                body += '</div>'
            if not shown:
                body += '<p>None.</p>'
            body += '</section>'
        body += f'<form method="post" action="/logout">{csrf_input}<button class="secondary">Sign out</button></form>'
        return layout(body)

    @app.post("/grant")
    @app.post("/action")
    @app.post("/logout")
    async def mutate(request: Request):
        user = identity(request)
        if not user:
            return Response(status_code=401)
        try:
            params = await form(request)
            csrf(request, params, user)
            if request.url.path == "/logout":
                request.session.clear()
            elif request.url.path == "/grant":
                extra = [x.strip() for x in params.get("extra", "").splitlines() if x.strip()]
                await run_in_threadpool(store.submit, user["id"], user["roles"],
                                        request.state.source, int(params.get("minutes", "")), extra)
            else:
                await run_in_threadpool(store.action, user["id"], user["roles"], request.state.source,
                                        params.get("action"), params.get("id"))
            return RedirectResponse("/", status_code=303)
        except (Denied, InvalidAddress, UnicodeError, ValueError):
            audit("request_denied", actor=user["id"], source_ip=request.state.source)
            return HTMLResponse("<p>Request rejected.</p><p><a href='/'>Return</a></p>", status_code=403)
        except OSError:
            audit("state_unavailable")
            return Response(status_code=503)
    return app


def from_env():
    store = Store(os.environ.get("STATE_FILE", "/data/state.json"))
    proxy = address(os.environ["TRUSTED_PROXY_IP"])
    if os.environ["MODE"] == "gate":
        return gate_app(store, proxy, os.environ.get("BYPASS_CIDRS", "").split())
    if os.environ["MODE"] != "portal":
        raise ValueError("Unknown mode")
    return portal_app(store, proxy, os.environ["PUBLIC_ORIGIN"], os.environ["OIDC_ISSUER"],
                      os.environ["OIDC_CLIENT_ID"], read_secret("OIDC_CLIENT_SECRET"),
                      read_secret("SESSION_SECRET"))
