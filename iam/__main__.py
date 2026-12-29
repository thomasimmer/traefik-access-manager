import argparse
import os
import urllib.request
from .policy import Store

parser = argparse.ArgumentParser()
parser.add_argument("command", choices=["init", "serve", "health"])
args = parser.parse_args()
if args.command == "init":
    Store(os.environ.get("STATE_FILE", "/data/state.json")).initialize()
else:
    mode = os.environ["MODE"]
    if mode not in ("portal", "gate"):
        raise ValueError("Unknown mode")
    port = int(os.environ.get("LISTEN_PORT", "8080" if mode == "portal" else "8081"))
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid listen port")
    if args.command == "health":
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as response:
            if response.status != 204:
                raise SystemExit(1)
    else:
        import uvicorn
        from .web import from_env
        uvicorn.run(from_env(), host="0.0.0.0", port=port, workers=1,
                    proxy_headers=False, access_log=False, limit_concurrency=128)
