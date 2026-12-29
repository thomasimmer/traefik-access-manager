#!/usr/bin/env bash
# Run only on an isolated CI runner: uses temporary internal Docker networks.
set -euo pipefail
image=${1:-iam:test}
prefix="iam-e2e-$$"
dir=$(mktemp -d)
trap 'docker rm -f "$prefix-proxy" "$prefix-gate" "$prefix-backend" >/dev/null 2>&1 || true; docker network rm "$prefix" >/dev/null 2>&1 || true; docker volume rm "$prefix" >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
docker network create --internal --subnet 10.253.241.0/24 "$prefix"
docker volume create "$prefix"
docker run --rm -v "$prefix:/data" "$image" init
docker run -d --name "$prefix-gate" --network "$prefix" --ip 10.253.241.3 -e MODE=gate -e TRUSTED_PROXY_IP=10.253.241.2 -e BYPASS_CIDRS=10.253.241.10/32 -v "$prefix:/data:ro" "$image"
docker run -d --name "$prefix-backend" --network "$prefix" --ip 10.253.241.4 --entrypoint python "$image" -m http.server 8080
cat > "$dir/dynamic.yml" <<'YAML'
http:
  routers:
    app:
      rule: PathPrefix(`/`)
      entryPoints: [web]
      middlewares: [gate]
      service: backend
  middlewares:
    gate:
      forwardAuth:
        address: http://10.253.241.3:8081/authorize
        trustForwardHeader: false
        authRequestHeaders: [X-IAM-Unused]
  services:
    backend:
      loadBalancer:
        servers:
          - url: http://10.253.241.4:8080
YAML
docker run -d --name "$prefix-proxy" --network "$prefix" --ip 10.253.241.2 -v "$dir:/conf:ro" traefik:latest --entrypoints.web.address=:8080 --entrypoints.web.forwardedheaders.insecure=false --providers.file.directory=/conf
probe() {
    docker run --rm --network "$prefix" --ip "$1" --entrypoint python "$image" -c '
import urllib.request, urllib.error, sys, time
expected = int(sys.argv[1])
headers = {"X-Forwarded-For": "10.253.241.10","Forwarded":"for=10.253.241.10"} if sys.argv[2] == "spoof" else {}
for i in range(30):
    try:
        try:
            with urllib.request.urlopen(urllib.request.Request("http://10.253.241.2:8080/", headers=headers), timeout=2) as r:
                status = r.status
        except urllib.error.HTTPError as e:
            status = e.code
        if status == expected:
            print("Expected status:", status)
            break
    except OSError:
        pass
    time.sleep(1)
else:
    raise SystemExit("Expected status not observed")
' "$2" "${3:-none}"
}
probe 10.253.241.10 200
probe 10.253.241.11 403
probe 10.253.241.11 403 spoof
docker rm -f "$prefix-gate"
# Preserve the gate IP with a container that has no listening service.
# This simulates connection refusal rather than a lengthy ARP timeout.
docker run -d --name "$prefix-gate" --network "$prefix" --ip 10.253.241.3 --entrypoint python "$image" -c 'import time; time.sleep(120)'
# An unavailable authorization service must not permit access.
docker run --rm --network "$prefix" --ip 10.253.241.10 --entrypoint python "$image" -c '
import urllib.request, urllib.error
try:
    urllib.request.urlopen("http://10.253.241.2:8080/",timeout=45)
except urllib.error.HTTPError as e:
    assert e.code >= 400
    print("Gate unavailable: denied with HTTP", e.code)
else:
    raise SystemExit("Gate outage permitted access")
'
