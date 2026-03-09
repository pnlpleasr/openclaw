#!/usr/bin/env bash
# iptables-setup.sh — Bare-metal network isolation for the security proxy.
#
# Uses a default-deny policy: all outbound traffic from the OpenClaw user is
# blocked, with explicit allowlist rules for the proxy port and DNS only.
# The proxy user has unrestricted outbound access to reach LLM APIs.
#
# Applies both IPv4 (iptables) and IPv6 (ip6tables) rules.
#
# Usage:
#   sudo ./iptables-setup.sh [--remove]
#
# Prerequisites:
#   - A dedicated system user for the proxy  (default: openclaw-proxy)
#   - A dedicated system user for OpenClaw   (default: openclaw)
#   - The proxy listens on 127.0.0.1:9999
#
# Persistence:
#   Rules are ephemeral (lost on reboot). Use the companion systemd service
#   openclaw-iptables.service for automatic re-application on boot, or install
#   iptables-persistent.

set -euo pipefail

PROXY_USER="${PROXY_USER:-openclaw-proxy}"
OPENCLAW_USER="${OPENCLAW_USER:-openclaw}"
PROXY_PORT="${PROXY_PORT:-9999}"
CHAIN_NAME="OPENCLAW_PROXY"

remove_rules() {
  echo "Removing ${CHAIN_NAME} iptables rules..."
  for cmd in iptables ip6tables; do
    "${cmd}" -D OUTPUT -j "${CHAIN_NAME}" 2>/dev/null || true
    "${cmd}" -F "${CHAIN_NAME}" 2>/dev/null || true
    "${cmd}" -X "${CHAIN_NAME}" 2>/dev/null || true
  done
  echo "Rules removed."
}

apply_rules() {
  # Idempotent: remove existing rules first
  remove_rules 2>/dev/null || true

  local openclaw_uid
  openclaw_uid="$(id -u "${OPENCLAW_USER}")"
  local proxy_uid
  proxy_uid="$(id -u "${PROXY_USER}")"

  echo "Applying ${CHAIN_NAME} rules (default-deny for ${OPENCLAW_USER})..."
  echo "  Proxy user:    ${PROXY_USER} (UID ${proxy_uid})"
  echo "  OpenClaw user: ${OPENCLAW_USER} (UID ${openclaw_uid})"
  echo "  Proxy port:    ${PROXY_PORT}"

  for cmd in iptables ip6tables; do
    # Create custom chain
    "${cmd}" -N "${CHAIN_NAME}"

    # 1. Proxy user: allow all outbound (reaches LLM APIs)
    "${cmd}" -A "${CHAIN_NAME}" -m owner --uid-owner "${proxy_uid}" -j ACCEPT

    # 2. OpenClaw user: allow loopback to proxy port
    "${cmd}" -A "${CHAIN_NAME}" -m owner --uid-owner "${openclaw_uid}" \
      -o lo -p tcp --dport "${PROXY_PORT}" -j ACCEPT

    # 3. OpenClaw user: allow DNS (needed for local hostname resolution)
    "${cmd}" -A "${CHAIN_NAME}" -m owner --uid-owner "${openclaw_uid}" \
      -p udp --dport 53 -j ACCEPT
    "${cmd}" -A "${CHAIN_NAME}" -m owner --uid-owner "${openclaw_uid}" \
      -p tcp --dport 53 -j ACCEPT

    # 4. OpenClaw user: allow established/related connections (for loopback responses)
    "${cmd}" -A "${CHAIN_NAME}" -m owner --uid-owner "${openclaw_uid}" \
      -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

    # 5. OpenClaw user: DEFAULT DENY — block all other outbound traffic.
    # This catches any port (443, 8443, 80, etc.) preventing bypass via
    # alternate ports, tunnels, or non-standard API endpoints.
    "${cmd}" -A "${CHAIN_NAME}" -m owner --uid-owner "${openclaw_uid}" \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null \
      || "${cmd}" -A "${CHAIN_NAME}" -m owner --uid-owner "${openclaw_uid}" -j REJECT

    # Attach chain to OUTPUT
    "${cmd}" -A OUTPUT -j "${CHAIN_NAME}"
  done

  echo "Rules applied. OpenClaw traffic is now routed through the proxy."
  echo ""
  echo "Verify with:"
  echo "  sudo -u ${OPENCLAW_USER} curl -s https://api.anthropic.com  # Should fail"
  echo "  sudo -u ${OPENCLAW_USER} curl -s http://127.0.0.1:${PROXY_PORT}/health  # Should succeed"
}

case "${1:-}" in
  --remove)
    remove_rules
    ;;
  *)
    apply_rules
    ;;
esac
