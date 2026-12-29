#!/usr/bin/env bash
# Publishes worker/ on Cloudflare Workers: https://HOST/<access label> gives the Apple DNS profile.
# The label is not part of the upload. The sign-in comes from tokenhub ('tokenhub login cloudflare').
# HOST must not be below a name whose CAA record only allows other issuers: Cloudflare then gets no certificate.
# usage: deploy-profile.sh HOST ZONE DNS_DOMAIN IP1,IP2,... [NAME]
set -euo pipefail
[ $# -ge 4 ] || { sed -n 2,5p "$0"; exit 2; }
HOST=$1 ZONE=$2 DNS_DOMAIN=$3 IPS=$4 NAME=${5:-smarterdns}
cd "$(dirname "${BASH_SOURCE[0]}")/.."
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
NODE=docker.io/library/node:24-slim

podman run --rm --security-opt label=disable -v "$PWD/worker:/w:ro" -w /w "$NODE" node --test profile.test.mjs
cp worker/index.js worker/profile.js "$OUT/"
podman run --rm --security-opt label=disable -v "$PWD:/src:ro" -v "$OUT:/out" \
  -v smarterdns-cargo-home:/cargo-home -v smarterdns-target:/cargo-target \
  -e CARGO_HOME=/cargo-home -e CARGO_TARGET_DIR=/cargo-target -w /src \
  "${SMARTERDNS_BUILDER_IMAGE:-localhost/lnxmaster-builder:f45}" \
  cargo run -q -- mobileconfig --sni "access-label.$DNS_DOMAIN" --ips "$IPS" --name "$NAME" --out /out/template.mobileconfig
grep -q "<string>access-label\.$DNS_DOMAIN</string>" "$OUT/template.mobileconfig"
# No logs and no preview URLs: the label is in the path of the request.
cat > "$OUT/wrangler.jsonc" <<EOF
{
  "name": "smarterdns-profile",
  "main": "index.js",
  "compatibility_date": "2026-12-01",
  "workers_dev": false,
  "preview_urls": false,
  "observability": { "enabled": false },
  "rules": [{ "type": "Text", "globs": ["**/*.mobileconfig"] }],
  "routes": [{ "pattern": "$HOST", "custom_domain": true }]
}
EOF
USER_ID=${CLOUDFLARE_USER:-$(tokenhub status --provider cloudflare | awk '$1 == "cloudflare" { print $2; exit }')}
CLOUDFLARE_API_TOKEN=$(tokenhub lease cloudflare "$USER_ID" --print-token)
# The header goes through a file descriptor, so that the token is not in the process list.
CLOUDFLARE_ACCOUNT_ID=$(curl -sS -H @<(printf 'Authorization: Bearer %s' "$CLOUDFLARE_API_TOKEN") \
  "https://api.cloudflare.com/client/v4/zones?name=$ZONE" |
  python3 -I -c 'import json,sys; r=json.load(sys.stdin).get("result") or []; print(r[0]["account"]["id"] if r else "")')
[ -n "$CLOUDFLARE_ACCOUNT_ID" ] || { echo "$USER_ID does not hold $ZONE"; exit 1; }
export CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID
podman run --rm --security-opt label=disable -v "$OUT:/work" -v smarterdns-npm:/root/.npm \
  -e WRANGLER_SEND_METRICS=false -e CLOUDFLARE_API_TOKEN -e CLOUDFLARE_ACCOUNT_ID -w /work "$NODE" \
  npx --yes wrangler@4 deploy -c wrangler.jsonc
