#!/usr/bin/env bash
# Bring up mcp-gate next to an existing privacyIDEA. Idempotent.
#
#   1. settings (./.env, created on first run; never commit it)
#   2. cloud side, once: authorization servers, scopes, two service apps (okta_setup.py)
#   3. a database role that can read the MFA log and nothing else, with its own password
#   4. an MFA admin account that may disable tokens and nothing else (pi_setup.py)
#   5. the MCP server in its own container, as a systemd user service
#
# The server's container gets: the code (read-only), where the identity provider is, the
# read-only database login and the one-right admin login. It does not get: any agent's key,
# the identity provider's admin token, the MFA server's real admin login, or a way to reach the SIEM host.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
say(){ printf '[up] %s\n' "$*"; }
die(){ printf '[up] FAILED: %s\n' "$*" >&2; exit 1; }
rnd(){ python3 -c 'import secrets; print(secrets.token_urlsafe(24))'; }
ENVF="$D/.env"; touch "$ENVF"; chmod 600 "$ENVF"
have(){ grep -q "^$1=" "$ENVF"; }
put(){ have "$1" || printf '%s=%s\n' "$1" "$2" >> "$ENVF"; }
SRC="${LAB_ENV:-$D/../push-fatigue/.env}"          # where the lab keeps its shared settings
from_lab(){ have "$1" || { v=$(sed -n "s/^$1=//p" "$SRC" 2>/dev/null | head -1); [ -n "$v" ] && printf '%s=%s\n' "$1" "$v" >> "$ENVF"; } || true; }
put MCP_PORT 18091
put PI_RESPONDER mcp-responder
put PI_RESPONDER_PASSWORD "$(rnd)"
put MCPGATE_DB_PASSWORD "$(rnd)"
put PI_ENV "$D/../.env"
put PI_CTR iamlab-privacyidea
put PI_DB_CTR iamlab-pi-db
put PI_NET iamlab-pi_default
for k in WAZUH_HOST WAZUH_PORT SYSLOG_HOST SIEM_EXEC OKTA_ADMIN_ENV; do from_lab $k; done   # the lab's values win...
put WAZUH_HOST 127.0.0.1                                                                    # ...over these defaults
put WAZUH_PORT 514
put SYSLOG_HOST iam-lab
set -a; . "$ENVF"; . "$PI_ENV"; set +a
RESOURCE="http://127.0.0.1:${MCP_PORT}/mcp"
IMG=localhost/iamlab-mcp-gate:2.3.0
CTR=iamlab-mcp-gate

# --- 2. cloud side --------------------------------------------------------------------------------
if [ ! -s "$D/.okta.env" ]; then
  [ -n "${OKTA_ADMIN_ENV:-}" ] || die "no .okta.env yet and OKTA_ADMIN_ENV is not set: run okta_setup.py once"
  ( cd "$D" && RESOURCE="$RESOURCE" OKTA_ADMIN_ENV="$OKTA_ADMIN_ENV" python3 okta_setup.py > .okta.env.new ) || die "identity provider setup"
  chmod 600 "$D/.okta.env.new"; mv "$D/.okta.env.new" "$D/.okta.env"; say "identity provider: configured"
fi
set -a; . "$D/.okta.env"; set +a

# --- 3. the read-only database role ----------------------------------------------------------------
podman exec -i "$PI_DB_CTR" psql -U pi -d pi -X -q -v ON_ERROR_STOP=1 -v pw="$MCPGATE_DB_PASSWORD" >/dev/null <<'SQL' || die "database role"
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'mcpgate_ro') THEN CREATE ROLE mcpgate_ro LOGIN; END IF;
END $$;
ALTER ROLE mcpgate_ro LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD :'pw';
ALTER ROLE mcpgate_ro SET default_transaction_read_only = on;
ALTER ROLE mcpgate_ro SET statement_timeout = '8s';
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM mcpgate_ro;
GRANT USAGE ON SCHEMA public TO mcpgate_ro;
GRANT SELECT (username, event_type, endpoint, timestamp) ON authentication_log TO mcpgate_ro;
SQL
say "database role mcpgate_ro: four columns of the MFA log, read-only"

# --- 4. the one-right MFA admin ---------------------------------------------------------------------
PI_URL="http://127.0.0.1:${PI_PORT:?PI_PORT missing from $PI_ENV}"
if ! podman exec "$PI_CTR" pi-manage admin list 2>/dev/null | grep -q "^$PI_RESPONDER\b"; then
  podman exec -i "$PI_CTR" sh -c 'read -r p; pi-manage admin add "$0" -p "$p" >/dev/null' "$PI_RESPONDER" <<< "$PI_RESPONDER_PASSWORD" || die "responder account"
fi
PI_URL="$PI_URL" PI_ADMIN="$PI_ADMIN" PI_ADMIN_PASSWORD="$PI_ADMIN_PASSWORD" PI_RESPONDER="$PI_RESPONDER" \
  PI_RESPONDER_PASSWORD="$PI_RESPONDER_PASSWORD" python3 "$D/pi_setup.py" >/dev/null || die "MFA admin policies"
say "MFA admin $PI_RESPONDER: may disable a token, nothing else"

# --- 5. the server -----------------------------------------------------------------------------------
podman image exists "$IMG" || { podman build -q --build-arg MCP_VERSION=2.3.0 -t "$IMG" "$D" >/dev/null || die "image build"; say "image built"; }
SENV="$D/.server.env"; CHANGED=
{
  printf 'ISSUER=%s\nRESOURCE=%s\nPORT=8000\n' "$ISSUER" "$RESOURCE"
  printf 'WAZUH_HOST=%s\nWAZUH_PORT=%s\nSYSLOG_HOST=%s\n' "$WAZUH_HOST" "$WAZUH_PORT" "$SYSLOG_HOST"
  printf 'PI_DB_HOST=%s\nPI_DB_USER=mcpgate_ro\nPI_DB_PASSWORD=%s\n' "$PI_DB_CTR" "$MCPGATE_DB_PASSWORD"
  printf 'PI_URL=http://%s:8080\nPI_RESPONDER=%s\nPI_RESPONDER_PASSWORD=%s\n' "$PI_CTR" "$PI_RESPONDER" "$PI_RESPONDER_PASSWORD"
} > "$SENV.new"
chmod 600 "$SENV.new"
cmp -s "$SENV.new" "$SENV" 2>/dev/null && rm -f "$SENV.new" || { mv "$SENV.new" "$SENV"; CHANGED=1; }
SUM=$(sha256sum < "$D/gate.py" | cut -c1-16)
UNITF="$HOME/.config/systemd/user/iam-mcp-gate.service"
mkdir -p "$(dirname "$UNITF")"
UNIT_WANT="[Unit]
Description=IAM lab: MCP server behind a cloud identity provider (code $SUM)

[Service]
ExecStartPre=-/usr/bin/podman rm -f -i $CTR
ExecStart=/usr/bin/podman run --rm --name $CTR --network $PI_NET -p 127.0.0.1:${MCP_PORT}:8000 --userns keep-id:uid=10001,gid=10001 --read-only --cap-drop=all --security-opt no-new-privileges --pids-limit 128 --memory 384m --env-file $SENV -v $D/gate.py:/app/gate.py:ro,z $IMG
ExecStop=/usr/bin/podman stop -t 5 $CTR
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target"
if [ "$(cat "$UNITF" 2>/dev/null)" != "$UNIT_WANT" ]; then
  printf '%s\n' "$UNIT_WANT" > "$UNITF"; systemctl --user daemon-reload; CHANGED=1; say "unit installed"
fi
systemctl --user enable -q iam-mcp-gate 2>/dev/null || true
if ! systemctl --user is-active -q iam-mcp-gate; then
  systemctl --user start iam-mcp-gate; say "server started"
elif [ -n "$CHANGED" ] || [ "$(podman inspect -f '{{.State.Running}}' "$CTR" 2>/dev/null)" != true ]; then
  systemctl --user restart iam-mcp-gate; say "server restarted (settings or code changed)"
fi
for i in $(seq 1 30); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 3 -X POST "$RESOURCE" -H 'content-type: application/json' -d '{}' || true)
  [ "$code" = 401 ] && { say "MCPGATE_UP"; exit 0; }
  sleep 1
done
die "the server does not answer on $RESOURCE (last status: ${code:-none})"
