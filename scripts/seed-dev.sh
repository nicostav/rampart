#!/usr/bin/env bash
# Seed a RUNNING dev instance with a fixed cast of tenants, users and firewalls so
# manual testing always starts from the same state. Talks to the HTTP API only.
#
#   docker compose -f docker-compose.yml -f compose.dev.yaml up -d --build
#   scripts/seed-dev.sh                       # reads FW_ADMIN_PASSWORD from the env or .env
#   SEED_URL=http://127.0.0.1:8000 SEED_PASSWORD=... scripts/seed-dev.sh
#
# Idempotent: existing tenants/users/firewalls are left alone, so it is safe to
# run again. To start over: `docker compose down -v` and bring the stack back up.
# Needs: curl, jq. DEV ONLY: every seeded account shares one well-known password,
# so the script refuses to talk to anything but localhost.
set -euo pipefail

cd "$(dirname "$0")/.."

BASE="${SEED_URL:-http://127.0.0.1:8000}"
PASS="${SEED_PASSWORD:-Rampart-dev-1}"       # password of every seeded account
ADMIN_NAME="${FW_ADMIN_NAME:-admin}"
ADMIN_PASS="${FW_ADMIN_PASSWORD:-}"
if [ -z "$ADMIN_PASS" ] && [ -f .env ]; then
  ADMIN_PASS="$(sed -n 's/^FW_ADMIN_PASSWORD=//p' .env | tail -n1)"
fi

case "$BASE" in
  http://127.0.0.1[:/]*|http://localhost[:/]*|http://\[::1\][:/]*) ;;
  *) echo "refusing to seed $BASE: dev instances on localhost only" >&2; exit 2 ;;
esac
[ -n "$ADMIN_PASS" ] || { echo "set FW_ADMIN_PASSWORD (env or .env): the bootstrap admin's password" >&2; exit 2; }
[ "${#PASS}" -ge 8 ] || { echo "SEED_PASSWORD must have at least 8 characters" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
RESP="$TMP/resp"

log() { printf '  %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; [ -s "$RESP" ] && sed 's/^/    /' "$RESP" >&2; exit 1; }

# req <jar> <method> <path> [json-body] -> prints the HTTP status, body in $RESP
req() {
  local jar="$1" method="$2" path="$3" body="${4:-}"
  local args=(-s -o "$RESP" -w '%{http_code}' -b "$jar" -c "$jar" -X "$method")
  [ -n "$body" ] && args+=(-H 'Content-Type: application/json' -d "$body")
  curl "${args[@]}" "$BASE$path" || true
}
# must <jar> <method> <path> <json> <ok-status>...: fail unless the status is one of them
must() {
  local jar="$1" method="$2" path="$3" body="$4" st; shift 4
  st="$(req "$jar" "$method" "$path" "$body")"
  for ok in "$@"; do [ "$st" = "$ok" ] && return 0; done
  die "$method $path -> $st"
}
login() { # login <jar> <name> <password>
  local st
  st="$(req "$1" POST /api/login "$(jq -nc --arg n "$2" --arg p "$3" '{name:$n,password:$p}')")"
  [ "$st" = 200 ] || die "login as $2 -> $st"
}

# ---- the cast --------------------------------------------------------------
# user:role per tenant. "multi" is editor in Acme and viewer in Globex.
TENANTS=(Acme Globex Valdoran)
ACME_USERS=("acme-admin:tenant_admin" "acme-editor:editor" "acme-viewer:viewer")
GLOBEX_USERS=("globex-admin:tenant_admin" "globex-editor:editor" "globex-viewer:viewer")
# firewalls: tenant|creator|name|vendor|file(s, comma separated)
VALDORAN_USERS=("valdoran-admin:tenant_admin" "valdoran-editor:editor" "valdoran-viewer:viewer")
FIREWALLS=(
  "Acme|acme-admin|acme-hq|mikrotik|samples/mt_hq.rsc"
  "Acme|acme-editor|acme-branch|mikrotik|samples/mt_branch.rsc"
  "Acme|acme-admin|acme-empty|mikrotik|"
  "Globex|globex-admin|globex-hq|pfsense|samples/pf_hq.xml"
  "Globex|globex-editor|globex-branch|opnsense|samples/opnsense_branch.xml"
  "Globex|globex-admin|globex-forti|fortigate|samples/fgt_hq.txt"
  "Globex|globex-admin|globex-panos|panos|samples/panos_hq.xml"
  "Valdoran|valdoran-admin|valdoran-hq|fortigate|samples/valdoran_hq_fortigate.conf"
  "Valdoran|valdoran-editor|valdoran-br1|opnsense|samples/valdoran_br1_opnsense.xml"
  "Valdoran|valdoran-admin|valdoran-br2|mikrotik|samples/valdoran_br2_mikrotik.rsc"
)

echo "== waiting for $BASE"
for i in $(seq 1 30); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/healthz" || true)" = 200 ] && break
  [ "$i" = 30 ] && die "no healthy instance at $BASE (is the dev stack up?)"
  sleep 1
done

SYS="$TMP/sys.jar"
echo "== signing in as $ADMIN_NAME (system admin)"
login "$SYS" "$ADMIN_NAME" "$ADMIN_PASS"

echo "== tenants"
for t in "${TENANTS[@]}"; do
  req "$SYS" GET /api/tenants >/dev/null
  if jq -e --arg n "$t" '.tenants[] | select(.name == $n)' "$RESP" >/dev/null; then
    log "$t exists"
  else
    must "$SYS" POST /api/tenants "$(jq -nc --arg n "$t" '{name:$n}')" 201
    log "$t created"
  fi
done
tenant_id() { req "$SYS" GET /api/tenants >/dev/null; jq -r --arg n "$1" '.tenants[] | select(.name == $n) | .id' "$RESP"; }

user_exists() { req "$SYS" GET /api/users >/dev/null; jq -e --arg n "$1" '.users[] | select(.name == $n)' "$RESP" >/dev/null; }

# ensure_user <name> <tenant|""> <role> [admin] [keep-pending]
ensure_user() {
  local name="$1" tenant="$2" role="$3" admin="${4:-}" pending="${5:-}" tid="" body tmp="Temp-$RANDOM$RANDOM-seed"
  [ -n "$tenant" ] && tid="$(tenant_id "$tenant")"
  if user_exists "$name"; then
    log "$name exists"
  else
    body="$(jq -nc --arg n "$name" --arg p "$tmp" --argjson t "${tid:-0}" --arg r "$role" --argjson a "${admin:-false}" \
      '{name:$n,password:$p,admin:$a} + (if $t != 0 then {tenant_id:$t,role:$r} else {} end)')"
    must "$SYS" POST /api/users "$body" 201
    if [ -z "$pending" ]; then # pick the final password so the account is usable right away
      local j="$TMP/u-$name.jar"
      login "$j" "$name" "$tmp"
      must "$j" POST /api/me/password "$(jq -nc --arg c "$tmp" --arg n "$PASS" '{current:$c,new:$n}')" 200
      rm -f "$j"
      log "$name created"
    else
      log "$name created (password change left pending; one-time password: $tmp)"
    fi
  fi
  # an existing user may lack the membership (e.g. the cast changed): add it, 409 = already there
  if [ -n "$tid" ]; then
    must "$SYS" POST "/api/tenants/$tid/members" "$(jq -nc --arg n "$name" --arg r "$role" '{name:$n,role:$r}')" 201 409
  fi
}

echo "== users"
ensure_user sysadmin2 "" "" true                   # system admin without any membership
for e in "${ACME_USERS[@]}";   do ensure_user "${e%%:*}" Acme   "${e##*:}"; done
for e in "${GLOBEX_USERS[@]}"; do ensure_user "${e%%:*}" Globex "${e##*:}"; done
for e in "${VALDORAN_USERS[@]}"; do ensure_user "${e%%:*}" Valdoran "${e##*:}"; done
ensure_user multi Acme editor
ensure_user multi Globex viewer
ensure_user outsider "" ""                         # no tenant: sees nothing
ensure_user pending-user Acme viewer "" keep-pending
ensure_user disabled-user Acme viewer
if user_exists disabled-user; then
  uid="$(jq -r '.users[] | select(.name == "disabled-user") | .id' "$RESP")"
  must "$SYS" PATCH "/api/users/$uid" '{"disabled":true}' 200
fi

echo "== firewalls"
declare -A JARS
jar_for() { # session of a seeded user, created on first use
  local u="$1"
  if [ -z "${JARS[$u]:-}" ]; then JARS[$u]="$TMP/$u.jar"; login "${JARS[$u]}" "$u" "$PASS"; fi
  printf '%s' "${JARS[$u]}"
}
for row in "${FIREWALLS[@]}"; do
  IFS='|' read -r tenant creator name vendor files <<<"$row"
  jar="$(jar_for "$creator")"
  tid="$(tenant_id "$tenant")"
  req "$jar" GET /api/firewalls >/dev/null
  fid="$(jq -r --arg n "$name" --argjson t "$tid" '.firewalls[] | select(.name == $n and .tenant_id == $t) | .id' "$RESP" | head -n1)"
  if [ -z "$fid" ]; then
    must "$jar" POST /api/firewalls "$(jq -nc --arg n "$name" --arg v "$vendor" --argjson t "$tid" '{name:$n,vendor:$v,tenant_id:$t}')" 201
    fid="$(jq -r .id "$RESP")"
    log "$name created in $tenant by $creator"
  else
    log "$name exists"
  fi
  req "$jar" GET "/api/firewalls/$fid/files" >/dev/null
  if [ -n "$files" ] && [ "$(jq '.files | length' "$RESP")" = 0 ]; then
    args=()
    IFS=',' read -ra fl <<<"$files"
    for f in "${fl[@]}"; do [ -f "$f" ] || die "missing sample $f"; args+=(-F "files=@$f"); done
    st="$(curl -s -o "$RESP" -w '%{http_code}' -b "$jar" "${args[@]}" "$BASE/api/firewalls/$fid/upload" || true)"
    [ "$st" = 200 ] || die "upload to $name -> $st"
    log "  uploaded $files"
  fi
done

cat <<EOF

== done. Every seeded account uses the password: $PASS
   $ADMIN_NAME        system admin + tenant admin of Default (your .env password)
   sysadmin2         system admin, no memberships (must NOT see any firewall data)
   acme-admin/-editor/-viewer, globex-admin/-editor/-viewer, valdoran-admin/-editor/-viewer   one per role and tenant
   multi             editor in Acme, viewer in Globex (creating a firewall needs tenant_id)
   outsider          no tenant
   pending-user      must change the password at first login (one-time password printed above on first run)
   disabled-user     cannot sign in
   Firewalls: Acme: acme-hq, acme-branch (MikroTik pair), acme-empty (no upload);
              Globex: globex-hq (pfSense) + globex-branch (OPNsense) S2S pair, globex-forti (FortiGate)
              Valdoran: valdoran-hq (FortiGate), valdoran-br1 (OPNsense), valdoran-br2 (MikroTik)
   $BASE/login.html
EOF
