#!/bin/bash
# CyberAI Sudoers Configuration Script
# Sets up NOPASSWD for security tools required by the 'kam' user.

USER_NAME="kam"
CONFIG_FILE="/etc/sudoers.d/cyberai"
TOOLS=(
    "/usr/bin/nmap"
    "/usr/bin/masscan"
    "/usr/bin/arp-scan"
    "/usr/bin/responder"
    "/usr/bin/netexec"
    "/usr/bin/nxc"
    "/usr/bin/bettercap"
    "/usr/bin/tcpdump"
    "/usr/bin/tshark"
    "/usr/sbin/iptables"
)

# Join tools with commas
TOOL_LIST=$(IFS=,; echo "${TOOLS[*]}")

echo "[*] Generating sudoers configuration for $USER_NAME..."

sudo bash -c "cat > $CONFIG_FILE" <<EOF
# CyberAI Security Tools Elevation
$USER_NAME ALL=(ALL) NOPASSWD: $TOOL_LIST
EOF

sudo chmod 440 $CONFIG_FILE

if sudo -u $USER_NAME sudo -n nmap --version > /dev/null 2>&1; then
    echo "[+] Sudoers configuration verified. User '$USER_NAME' can now run security tools with sudo."
else
    echo "[!] Sudoers verification failed. Please check /etc/sudoers.d/cyberai permissions."
fi
