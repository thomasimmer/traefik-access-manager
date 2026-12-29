import argparse
import os
from .policy import Store

parser = argparse.ArgumentParser()
parser.add_argument("command", choices=["init", "serve"])
args = parser.parse_args()
if args.command == "init":
    Store(os.environ.get("STATE_FILE", "/data/state.json")).initialize()
else:
    import uvicorn
    from .web import from_env
    uvicorn.run(from_env(), host="0.0.0.0", port=8080 if os.environ["MODE"] == "portal" else 8081,
                proxy_headers=False, access_log=False, limit_concurrency=128)
