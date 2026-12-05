#!/usr/bin/env bash
# ==============================================================================
# DCN Collaboration Suite — Production Linux Firewall & Kernel Hardening Script
# ==============================================================================
# Enforces default-deny ingress, strict port allowlisting, SSH rate limiting,
# SYN-flood & spoofing kernel defenses (sysctl), and optional TURN/LAN ports.
#
# Usage:
#   sudo bash firewall_harden.sh                 # Web HTTPS (443) + SSH (22) only
#   sudo ALLOW_TURN=1 bash firewall_harden.sh    # Also allow coturn UDP 3478/49160-49200
#   sudo ALLOW_LAN=1 bash firewall_harden.sh     # Also allow desktop TLS ports 5000-5002
# ==============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Run as root: sudo bash $0" >&2
  exit 1
fi

SSH_PORT="${SSH_PORT:-22}"
ALLOW_TURN="${ALLOW_TURN:-0}"
ALLOW_LAN="${ALLOW_LAN:-0}"

echo "[1/3] Applying Linux kernel TCP/IP hardening (/etc/sysctl.d/99-dcn-hardening.conf)..."
cat <<'EOF' > /etc/sysctl.d/99-dcn-hardening.conf
# SYN flood & TCP exhaustion defense
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_rfc1337 = 1

# Reverse-path filtering (anti-IP spoofing)
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Disable ICMP redirects & source routing
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0

# Ignore broadcast pings & bogus ICMP errors
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Kernel pointer & dmesg isolation
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
EOF
sysctl --system >/dev/null

echo "[2/3] Configuring UFW default-deny firewall..."
if ! command -v ufw >/dev/null 2>&1; then
  echo "[WARN] ufw is not installed. Install with: apt-get install -y ufw" >&2
  exit 1
fi

ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw default deny routed

# Rate-limited SSH (blocks brute force)
ufw limit "${SSH_PORT}/tcp" comment "SSH rate-limited"

# HTTPS / WSS (443) + ACME HTTP-01 redirect (80)
ufw allow 443/tcp comment "DCN HTTPS/WSS"
ufw allow 80/tcp comment "HTTP->HTTPS redirect"

if [[ "${ALLOW_TURN}" == "1" ]]; then
  ufw allow 3478/udp comment "coturn STUN/TURN"
  ufw allow 3478/tcp comment "coturn TURN TCP"
  ufw allow 49160:49200/udp comment "coturn media relay"
fi

if [[ "${ALLOW_LAN}" == "1" ]]; then
  ufw allow 5000:5002/tcp comment "DCN Desktop TLS Suite"
fi

ufw logging on
ufw --force enable

echo "[3/3] Active firewall rules:"
ufw status verbose
echo "[OK] DCN server firewall & kernel hardening complete."
