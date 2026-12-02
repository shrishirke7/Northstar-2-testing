#!/usr/bin/env bash
# Northstar IT — Ubuntu Host Bridge + QEMU-KVM + Enterprise Samba NAS One-Shot Setup
# Connects the Northstar Docker app to native Ubuntu libvirt/KVM, Samba SMB, ZFS, and ONLYOFFICE.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Please run as root or with sudo: sudo bash setup-host-bridge.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
if [[ -f "$SCRIPT_DIR/.env" && -f "$SCRIPT_DIR/northstar-updater.py" ]]; then
  INSTALL_DIR="$SCRIPT_DIR"
elif [[ -f "/opt/northstar-it/.env" && -f "/opt/northstar-it/northstar-updater.py" ]]; then
  INSTALL_DIR="/opt/northstar-it"
else
  INSTALL_DIR="$SCRIPT_DIR"
fi

echo "======================================================================"
echo "  Northstar IT — Ubuntu Host Bridge, QEMU-KVM & Samba NAS Setup"
echo "  Install Directory : $INSTALL_DIR"
echo "======================================================================"

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a

echo "==> [1/5] Installing native Ubuntu KVM & Samba NAS packages (non-interactive)..."
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -y >/dev/null 2>&1 || true
  # Core KVM + Samba + ACL + rsync (no interactive krb5-user prompts!)
  apt-get install -y --no-install-recommends \
    python3 qemu-kvm libvirt-daemon-system libvirt-clients virtinst bridge-utils qemu-utils \
    samba smbclient acl rsync lsyncd || true
  # Optional ZFS utilities (non-fatal if kernel headers differ)
  apt-get install -y zfsutils-linux >/dev/null 2>&1 || true
fi

echo "==> [2/5] Preparing KVM libvirt storage, default network & ISO directories..."
mkdir -p /var/lib/libvirt/images /var/lib/libvirt/isos /var/lib/libvirt/boot
chmod 755 /var/lib/libvirt/images /var/lib/libvirt/isos /var/lib/libvirt/boot 2>/dev/null || true
if command -v systemctl >/dev/null 2>&1; then
  systemctl enable --now libvirtd >/dev/null 2>&1 || true
fi
if command -v virsh >/dev/null 2>&1; then
  virsh net-start default >/dev/null 2>&1 || true
  virsh net-autostart default >/dev/null 2>&1 || true
fi

echo "==> [3/5] Preparing unified NAS shared storage & Samba group permissions..."
groupadd -f sambashare 2>/dev/null || true
mkdir -p "$INSTALL_DIR/uploads/nas_shares" "$INSTALL_DIR/uploads/kvm_isos" "$INSTALL_DIR/uploads/pxe_images"
# Keep .env & secrets strict (600/700), allow smbd & libvirt-qemu to traverse uploads/
chmod 755 "$INSTALL_DIR/uploads" "$INSTALL_DIR/uploads/kvm_isos" "$INSTALL_DIR/uploads/pxe_images" 2>/dev/null || true
chgrp -R sambashare "$INSTALL_DIR/uploads/nas_shares" 2>/dev/null || true
chmod -R 2775 "$INSTALL_DIR/uploads/nas_shares" 2>/dev/null || true
if command -v setfacl >/dev/null 2>&1; then
  setfacl -R -m g:sambashare:rwx -m d:g:sambashare:rwx -m u:10001:rwx -m d:u:10001:rwx "$INSTALL_DIR/uploads/nas_shares" 2>/dev/null || true
fi

echo "==> [4/5] Opening UFW firewall ports for Samba (139/445) & ONLYOFFICE (8086)..."
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow 137/udp >/dev/null 2>&1 || true
  ufw allow 138/udp >/dev/null 2>&1 || true
  ufw allow 139/tcp >/dev/null 2>&1 || true
  ufw allow 445/tcp >/dev/null 2>&1 || true
  ufw allow 8086/tcp >/dev/null 2>&1 || true
fi

echo "==> [5/5] Installing & starting Northstar Host Bridge daemon (northstar-updater.service)..."
mkdir -p /run/northstar-updater
chmod 755 /run/northstar-updater
chmod +x "$INSTALL_DIR/northstar-updater.py" 2>/dev/null || true

cat > /etc/systemd/system/northstar-updater.service <<EOF
[Unit]
Description=Northstar IT Host Bridge & Auto-Updater (KVM, Samba NAS, Docker, SSL)
After=network-online.target docker.service libvirtd.service
Wants=network-online.target docker.service

[Service]
Type=simple
Environment=NORTHSTAR_INSTALL_DIR=$INSTALL_DIR
ExecStartPre=/bin/mkdir -p /run/northstar-updater
ExecStart=/usr/bin/python3 $INSTALL_DIR/northstar-updater.py
Restart=always
RestartSec=3
WorkingDirectory=$INSTALL_DIR

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable northstar-updater.service >/dev/null 2>&1 || true
systemctl restart northstar-updater.service

# Wait up to 6 seconds for Unix socket to come up and verify live IPC response
sleep 1
python3 - <<'PYCHK'
import json, socket, sys, time
sock_path = "/run/northstar-updater/updater.sock"
for _ in range(10):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(4)
        s.connect(sock_path)
        s.sendall(b'{"action":"kvm_info"}\n')
        raw = s.recv(65536).decode("utf-8", errors="ignore").strip()
        s.close()
        data = json.loads(raw or "{}")
        if data.get("ok"):
            print(f"  [OK] Host Bridge ONLINE -> {sock_path}")
            print(f"       KVM/libvirt available : {data.get('available')} (HW accel: {data.get('kvmHardwareAccel')}, {data.get('cpuCores')} vCPU)")
            sys.exit(0)
    except Exception:
        time.sleep(0.5)
print("  [WARN] Host Bridge socket did not respond yet. Check: journalctl -u northstar-updater -n 40")
sys.exit(1)
PYCHK

# Restart Northstar app container if running so it picks up any freshly created /run/northstar-updater mount
if [[ -f "$INSTALL_DIR/compose.yaml" ]] && command -v docker >/dev/null 2>&1; then
  (cd "$INSTALL_DIR" && docker compose up -d app >/dev/null 2>&1 || true)
fi

echo
echo "======================================================================"
echo "  SUCCESS: Ubuntu Host Bridge is LIVE!"
echo "  - Refresh QEMU-KVM in Northstar -> shows 'Connected (libvirt)'"
echo "  - In NAS & File Server -> click 'Apply & Reload Samba' and create"
echo "    a Local SMB User so Windows \\\\$(hostname -I | awk '{print $1}') connects cleanly!"
echo "======================================================================"
