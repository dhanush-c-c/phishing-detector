#!/usr/bin/env bash
#
# Egress firewall for the scanner container (test plan Problem 4, S-12).
#
# `validate_target` is a submit-time check. It cannot see redirects, sub-
# resources, or DNS rebinding (the name can resolve public during the check and
# private when Chrome resolves it). The only control that covers those is the
# network layer: drop outbound traffic from the scanner to private / reserved
# space so a redirect to http://169.254.169.254/ simply cannot complete.
#
# Run on the Docker HOST (needs root). Rules live in the DOCKER-USER chain so
# they are evaluated before Docker's own forwarding rules.
#
# The scanner container must egress through the Docker bridge for this to
# apply. If the analyse step runs on the host instead, apply the same table to
# the OUTPUT chain.

set -euo pipefail

CHAIN="DOCKER-USER"

# Private, loopback, link-local and CGNAT ranges that must never be reachable
# from the scanner. fc00::/7 covers the IPv6 unique-local range; ::1 and fe80::
# are covered by the broader v6 denies below.
BLOCKED_V4=(
  "127.0.0.0/8"
  "10.0.0.0/8"
  "172.16.0.0/12"
  "192.168.0.0/16"
  "169.254.0.0/16"
  "100.64.0.0/10"
)
BLOCKED_V6=(
  "::1/128"
  "fc00::/7"
  "fe80::/10"
)

echo "Installing scanner egress rules in ${CHAIN} ..."

# Idempotency: drop any previous copy of our rules.
iptables  -t filter -D "${CHAIN}" -j PD_SCANNER_EGRESS 2>/dev/null || true
ip6tables -t filter -D "${CHAIN}" -j PD_SCANNER_EGRESS 2>/dev/null || true
iptables  -t filter -F PD_SCANNER_EGRESS 2>/dev/null || true
ip6tables -t filter -F PD_SCANNER_EGRESS 2>/dev/null || true

iptables  -t filter -N PD_SCANNER_EGRESS
ip6tables -t filter -N PD_SCANNER_EGRESS

for cidr in "${BLOCKED_V4[@]}"; do
  iptables -t filter -A PD_SCANNER_EGRESS -d "${cidr}" -j REJECT
done
for cidr in "${BLOCKED_V6[@]}"; do
  ip6tables -t filter -A PD_SCANNER_EGRESS -d "${cidr}" -j REJECT
done

# Allow established/related replies through untouched.
iptables  -t filter -A PD_SCANNER_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
ip6tables -t filter -A PD_SCANNER_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

# Jump from DOCKER-USER into our chain.
iptables  -t filter -I "${CHAIN}" 1 -j PD_SCANNER_EGRESS
ip6tables -t filter -I "${CHAIN}" 1 -j PD_SCANNER_EGRESS

echo "Done. Verify with:  docker exec <scanner> curl -m 3 http://169.254.169.254/"
echo "Expected: connection refused/timeout (S-12 passes)."
