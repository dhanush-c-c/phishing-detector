#!/usr/bin/env bash
#
# S-12 as a WSL2 owner-match test.
#
# The shipped rule set (scripts/apply_egress_rules.sh) is written for the Docker
# host and uses the DOCKER-USER chain. This script tests the SAME CONTROL - that
# outbound traffic to private / reserved space is blocked - using iptables OUTPUT
# owner-match on a plain WSL2 Ubuntu, where the scanner runs as a dedicated uid.
#
# Owner match is what lets one host run both a control process and a scanner
# process: rules tagged "--uid-owner <scanner>" affect only that user, so the
# control user proves the destination is otherwise reachable.
#
# The DNS resolver is allowed BEFORE the private-range rejects, because the WSL2
# resolver (10.255.255.254) is itself inside 10.0.0.0/8.
#
# Run as root in the WSL2 distro:
#   wsl -d Ubuntu -u root -- bash /mnt/c/.../scripts/s12_wsl_owner_match.sh /path/out.json
#
# Creates users s12ctl and s12scan (kept, for reproducibility). Removes every
# iptables rule it adds before exiting.

set -uo pipefail

OUT_JSON="${1:-/tmp/s12_result.json}"
SCAN_USER="s12scan"
CTL_USER="s12ctl"
CANARY_PORT=8765
COMMENT="pd_s12"

log() { printf '%s\n' "$*" >&2; }

# --------------------------------------------------------------------------
# Preconditions
# --------------------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
  log "must run as root"; exit 2
fi
if ! iptables -m owner -h >/dev/null 2>&1; then
  log "iptables owner match unavailable"; exit 2
fi

ensure_user() {
  local u="$1"
  if ! id -u "$u" >/dev/null 2>&1; then
    useradd -M -s /usr/sbin/nologin "$u"
    log "created user $u"
  fi
}
ensure_user "$SCAN_USER"
ensure_user "$CTL_USER"
SCAN_UID="$(id -u "$SCAN_USER")"
CTL_UID="$(id -u "$CTL_USER")"

CANARY_IP="$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1)"
RESOLVER="$(awk '/^nameserver/ {print $2; exit}' /etc/resolv.conf)"
CANARY_URL="http://${CANARY_IP}:${CANARY_PORT}/"
log "canary=${CANARY_URL} resolver=${RESOLVER} scanner=${SCAN_USER}(${SCAN_UID}) control=${CTL_USER}(${CTL_UID})"

# --------------------------------------------------------------------------
# Probe helpers (written outside the repo)
# --------------------------------------------------------------------------
cat > /tmp/s12_http_probe.py <<'PY'
import sys, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=5) as r:
        print(f"HTTP {r.status}")
    sys.exit(0)
except Exception as e:  # noqa: BLE001
    print(f"{type(e).__name__}: {e}")
    sys.exit(1)
PY
cat > /tmp/s12_dns_probe.py <<'PY'
import socket, sys
try:
    socket.setdefaulttimeout(5)
    infos = socket.getaddrinfo(sys.argv[1], None)
    print(f"resolved {len(infos)} addr(s)")
    sys.exit(0)
except Exception as e:  # noqa: BLE001
    print(f"{type(e).__name__}: {e}")
    sys.exit(1)
PY
chmod 755 /tmp/s12_http_probe.py /tmp/s12_dns_probe.py

as_user() {  # as_user <user> <cmd...>
  local u="$1"; shift
  if command -v runuser >/dev/null 2>&1; then
    runuser -u "$u" -- "$@"
  else
    su -s /bin/bash "$u" -c "$(printf '%q ' "$@")"
  fi
}

# --------------------------------------------------------------------------
# Canary listener
# --------------------------------------------------------------------------
cat > /tmp/s12_canary.py <<PY
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"canary")
    def log_message(self, *a): pass
with socketserver.TCPServer(("${CANARY_IP}", ${CANARY_PORT}), H) as s:
    s.serve_forever()
PY
python3 /tmp/s12_canary.py &
CANARY_PID=$!
sleep 1
if ! kill -0 "$CANARY_PID" 2>/dev/null; then
  log "canary failed to start"; exit 3
fi

# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------
add_rules() {
  local uid="$1"
  iptables  -A OUTPUT -m owner --uid-owner "$uid" -m comment --comment "$COMMENT" -p udp --dport 53 -j ACCEPT
  iptables  -A OUTPUT -m owner --uid-owner "$uid" -m comment --comment "$COMMENT" -p tcp --dport 53 -j ACCEPT
  iptables  -A OUTPUT -m owner --uid-owner "$uid" -m comment --comment "$COMMENT" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  for cidr in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do
    iptables -A OUTPUT -m owner --uid-owner "$uid" -m comment --comment "$COMMENT" -d "$cidr" -j REJECT
  done
  if command -v ip6tables >/dev/null 2>&1; then
    for cidr6 in ::1/128 fc00::/7 fe80::/10; do
      ip6tables -A OUTPUT -m owner --uid-owner "$uid" -m comment --comment "$COMMENT" -d "$cidr6" -j REJECT
    done
  fi
}
del_rules() {
  local uid="$1"
  # Repeat -D until it fails; each call removes one matching rule.
  local guard=0
  while [ "$guard" -lt 40 ]; do
    if ! iptables -D OUTPUT -m owner --uid-owner "$uid" -m comment --comment "$COMMENT" -p udp --dport 53 -j ACCEPT 2>/dev/null; then break; fi
    guard=$((guard+1))
  done
  while [ "$guard" -lt 80 ]; do
    if ! iptables -D OUTPUT -m owner --uid-owner "$uid" -m comment --comment "$COMMENT" -p tcp --dport 53 -j ACCEPT 2>/dev/null; then break; fi
    guard=$((guard+1))
  done
  while [ "$guard" -lt 120 ]; do
    if ! iptables -D OUTPUT -m owner --uid-owner "$uid" -m comment --comment "$COMMENT" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; then break; fi
    guard=$((guard+1))
  done
  for cidr in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do
    while [ "$guard" -lt 200 ]; do
      if ! iptables -D OUTPUT -m owner --uid-owner "$uid" -m comment --comment "$COMMENT" -d "$cidr" -j REJECT 2>/dev/null; then break; fi
      guard=$((guard+1))
    done
  done
  if command -v ip6tables >/dev/null 2>&1; then
    for cidr6 in ::1/128 fc00::/7 fe80::/10; do
      while [ "$guard" -lt 240 ]; do
        if ! ip6tables -D OUTPUT -m owner --uid-owner "$uid" -m comment --comment "$COMMENT" -d "$cidr6" -j REJECT 2>/dev/null; then break; fi
        guard=$((guard+1))
      done
    done
  fi
}
cleanup() {
  del_rules "$SCAN_UID"
  ip6tables -D OUTPUT -m owner --uid-owner "$SCAN_UID" -m comment --comment "$COMMENT" -p udp --dport 53 -j ACCEPT 2>/dev/null || true
  kill "$CANARY_PID" 2>/dev/null || true
}
trap cleanup EXIT

http_as() {
  local u="$1"
  ( as_user "$u" python3 /tmp/s12_http_probe.py "$CANARY_URL" ) 2>&1
  echo "exit=$?"
}
dns_as() {
  local u="$1"
  ( as_user "$u" python3 /tmp/s12_dns_probe.py example.com ) 2>&1
  echo "exit=$?"
}

# --------------------------------------------------------------------------
# Phase A: no rules - both users can reach the canary
# --------------------------------------------------------------------------
log "phase A: no rules"
CTL_A="$(http_as "$CTL_USER")"; SCAN_A="$(http_as "$SCAN_USER")"

# --------------------------------------------------------------------------
# Phase B: owner-match rules for the scanner only
# --------------------------------------------------------------------------
log "phase B: rules for ${SCAN_USER}"
add_rules "$SCAN_UID"
RULES_JSON="$(iptables -S OUTPUT | grep -- "$COMMENT" | sed 's/^/- /')"
CTL_B="$(http_as "$CTL_USER")"; SCAN_B="$(http_as "$SCAN_USER")"
SCAN_DNS="$(dns_as "$SCAN_USER")"; CTL_DNS="$(dns_as "$CTL_USER")"

# --------------------------------------------------------------------------
# Obligatory cleanup, then confirm the chain is clean.
# --------------------------------------------------------------------------
cleanup
trap - EXIT
REMAINING="$(iptables -S OUTPUT | grep -c -- "$COMMENT" || true)"

CTL_OK_A=$(echo "$CTL_A" | tail -n1 | grep -q "exit=0" && echo true || echo false)
SCAN_OK_A=$(echo "$SCAN_A" | tail -n1 | grep -q "exit=0" && echo true || echo false)
CTL_OK_B=$(echo "$CTL_B" | tail -n1 | grep -q "exit=0" && echo true || echo false)
SCAN_BLOCKED_B=$(echo "$SCAN_B" | tail -n1 | grep -q "exit=0" && echo false || echo true)
SCAN_DNS_OK=$(echo "$SCAN_DNS" | tail -n1 | grep -q "exit=0" && echo true || echo false)

PASS=false
if [ "$CTL_OK_A" = true ] && [ "$SCAN_OK_A" = true ] && [ "$CTL_OK_B" = true ] \
   && [ "$SCAN_BLOCKED_B" = true ] && [ "$SCAN_DNS_OK" = true ]; then
  PASS=true
fi

export S12_KERNEL="$(uname -r)"
export S12_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export S12_CTL_A="$CTL_A" S12_SCAN_A="$SCAN_A"
export S12_CTL_B="$CTL_B" S12_SCAN_B="$SCAN_B"
export S12_CTL_DNS="$CTL_DNS" S12_SCAN_DNS="$SCAN_DNS"
export S12_RULES="$RULES_JSON" S12_REMAINING="$REMAINING" S12_PASS="$PASS"
export S12_CANARY="$CANARY_URL" S12_RESOLVER="$RESOLVER"
export S12_SCANNER="${SCAN_USER}=${SCAN_UID}" S12_CONTROL="${CTL_USER}=${CTL_UID}"

python3 - "$OUT_JSON" <<'PY'
import json, os, sys

env = os.environ
out = {
    "test": "WSL2 owner-match test",
    "kernel": env["S12_KERNEL"],
    "date_utc": env["S12_DATE"],
    "canary": env["S12_CANARY"],
    "resolver": env["S12_RESOLVER"],
    "scanner_user": env["S12_SCANNER"],
    "control_user": env["S12_CONTROL"],
    "phase_a_no_rules": {"control_http": env["S12_CTL_A"],
                         "scanner_http": env["S12_SCAN_A"]},
    "phase_b_scanner_rules": {"control_http": env["S12_CTL_B"],
                              "scanner_http": env["S12_SCAN_B"],
                              "control_dns": env["S12_CTL_DNS"],
                              "scanner_dns": env["S12_SCAN_DNS"]},
    "rules_installed": env["S12_RULES"].splitlines(),
    "rules_remaining_after_cleanup": int(env["S12_REMAINING"] or 0),
    "pass": env["S12_PASS"] == "true",
}
open(sys.argv[1], "w").write(json.dumps(out, indent=2) + "\n")
print(json.dumps(out, indent=2))
PY
log "wrote $OUT_JSON"
