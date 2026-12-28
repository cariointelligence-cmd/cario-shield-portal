#!/usr/bin/env bash
# CARIO Shield Auto-Blocker v2 - One-Command Cloudflare Zero Trust Gateway API Sync
# Client: CARIO Intelligence Oy (cariointel.com) | Generated: 2026-12-28T15:35:51Z
# Usage: CF_API_TOKEN=xxx CF_ACCOUNT_ID=yyy bash ./feeds/cloudflare_sync.sh ./feeds/blocked_domains.txt
set -euo pipefail

FEED_FILE="${1:-./feeds/blocked_domains.txt}"
LIST_NAME="${CF_LIST_NAME:-CARIO-Shield-AutoBlock-cariointel.com}"

if [[ -z "${CF_API_TOKEN:-}" || -z "${CF_ACCOUNT_ID:-}" ]]; then
  echo "ERROR: Set CF_API_TOKEN and CF_ACCOUNT_ID environment variables first." >&2
  exit 1
fi
if [[ ! -f "$FEED_FILE" ]]; then
  echo "ERROR: Feed file not found: $FEED_FILE" >&2
  exit 1
fi

ITEMS_JSON=$(python3 -c "import sys,json; ds=[l.strip() for l in open(sys.argv[1]) if l.strip() and not l.strip().startswith('#')]; print(json.dumps([{'value':d} for d in ds]))" "$FEED_FILE")
if [[ "$ITEMS_JSON" == "[]" ]]; then
  echo "CARIO Shield: 0 domains in $FEED_FILE - nothing to sync."
  exit 0
fi

API_BASE="https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT_ID}/gateway/lists"
EXISTING_ID=$(curl -fsS -H "Authorization: Bearer ${CF_API_TOKEN}" "$API_BASE" | python3 -c "import sys,json; d=json.load(sys.stdin).get('result') or []; print(next((x['id'] for x in d if x.get('name')==sys.argv[1]), ''))" "$LIST_NAME")

if [[ -n "$EXISTING_ID" ]]; then
  curl -fsS -X PUT "${API_BASE}/${EXISTING_ID}" -H "Authorization: Bearer ${CF_API_TOKEN}" -H "Content-Type: application/json" --data "{"name":"${LIST_NAME}","description":"Synced by CARIO Shield v2","items":${ITEMS_JSON}}" >/dev/null
  echo "Updated Cloudflare Zero Trust list $LIST_NAME ($EXISTING_ID)."
else
  curl -fsS -X POST "$API_BASE" -H "Authorization: Bearer ${CF_API_TOKEN}" -H "Content-Type: application/json" --data "{"name":"${LIST_NAME}","type":"DOMAIN","description":"Created by CARIO Shield v2","items":${ITEMS_JSON}}" >/dev/null
  echo "Created Cloudflare Zero Trust list $LIST_NAME."
fi
