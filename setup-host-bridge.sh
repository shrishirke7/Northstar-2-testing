#!/usr/bin/env bash
# Northstar IT — Complete Ubuntu Host Bridge + KVM + Samba NAS + ONLYOFFICE + Wazuh Prep Script
# Safe & idempotent: run anytime with `sudo bash setup-host-bridge.sh`
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Please run as root or with sudo: sudo bash setup-host-bridge.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
if [[ -d "$SCRIPT_DIR/.git" ]]; then
  git -C "$SCRIPT_DIR" config core.fileMode false 2>/dev/null || true
fi
if [[ -f "$SCRIPT_DIR/.env" && -f "$SCRIPT_DIR/northstar-updater.py" ]]; then
  INSTALL_DIR="$SCRIPT_DIR"
elif [[ -f "/opt/northstar-it/.env" && -f "/opt/northstar-it/northstar-updater.py" ]]; then
  INSTALL_DIR="/opt/northstar-it"
else
  INSTALL_DIR="$SCRIPT_DIR"
fi

SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo '127.0.0.1')"

echo "======================================================================"
echo "  Northstar IT — Complete Ubuntu Host Bridge & Infrastructure Setup"
echo "  Install Directory : $INSTALL_DIR"
echo "  Server LAN IP     : $SERVER_IP"
echo "======================================================================"

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a

echo "==> [1/6] Installing native Ubuntu KVM, Samba NAS & RSYNC Migration packages (non-interactive)..."
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -y >/dev/null 2>&1 || true
  apt-get install -y --no-install-recommends \
    python3 git curl qemu-kvm libvirt-daemon-system libvirt-clients virtinst bridge-utils qemu-utils \
    samba smbclient cifs-utils sshpass acl rsync lsyncd || true
  apt-get install -y zfsutils-linux >/dev/null 2>&1 || true
fi

echo "==> [2/6] Configuring kernel sysctl for Wazuh (vm.max_map_count=262144) & KVM storage..."
sysctl -w vm.max_map_count=262144 >/dev/null 2>&1 || true
echo "vm.max_map_count=262144" > /etc/sysctl.d/99-wazuh.conf 2>/dev/null || true
mkdir -p /var/lib/libvirt/images /var/lib/libvirt/isos /var/lib/libvirt/boot
chmod 755 /var/lib/libvirt/images /var/lib/libvirt/isos /var/lib/libvirt/boot 2>/dev/null || true
if command -v systemctl >/dev/null 2>&1; then
  systemctl enable --now libvirtd >/dev/null 2>&1 || true
fi
if command -v virsh >/dev/null 2>&1; then
  virsh net-start default >/dev/null 2>&1 || true
  virsh net-autostart default >/dev/null 2>&1 || true
fi

echo "==> [3/6] Preparing unified NAS shared storage, Cloud Drive SMB folders, KVM ISOs & Migration mount root..."
groupadd -f sambashare 2>/dev/null || true
mkdir -p "$INSTALL_DIR/uploads/nas_shares" "$INSTALL_DIR/uploads/cloud_drive" "$INSTALL_DIR/uploads/kvm_isos" "$INSTALL_DIR/uploads/pxe_images" "$INSTALL_DIR/pxe-config" "$INSTALL_DIR/rustdesk-data" /mnt/northstar-migrate
if [[ ! -f "$INSTALL_DIR/pxe-config/dnsmasq.conf" ]]; then
  cat > "$INSTALL_DIR/pxe-config/dnsmasq.conf" <<EOF
# Managed by Northstar PXE Module
port=0
enable-tftp
tftp-root=/tftpboot
dhcp-range=$SERVER_IP,proxy
EOF
fi
chmod 755 "$INSTALL_DIR/uploads" "$INSTALL_DIR/uploads/kvm_isos" "$INSTALL_DIR/uploads/pxe_images" 2>/dev/null || true
# Grant traverse-only (--x) ACL to group sambashare on ancestor directories (e.g. /home/erpclusture1)
# so Samba users can cleanly enter uploads/nas_shares & uploads/cloud_drive without listing parent home dirs!
if command -v setfacl >/dev/null 2>&1; then
  CUR_ANC="$INSTALL_DIR/uploads"
  while [[ "$CUR_ANC" != "/" && -n "$CUR_ANC" ]]; do
    setfacl -m g:sambashare:--x "$CUR_ANC" 2>/dev/null || true
    CUR_ANC="$(dirname "$CUR_ANC")"
  done
fi
for SMB_DIR in "$INSTALL_DIR/uploads/nas_shares" "$INSTALL_DIR/uploads/cloud_drive"; do
  chgrp -R sambashare "$SMB_DIR" 2>/dev/null || true
  chmod 2775 "$SMB_DIR" 2>/dev/null || true
  chmod -R g+rwX "$SMB_DIR" 2>/dev/null || true
  if command -v setfacl >/dev/null 2>&1; then
    setfacl -R -m g:sambashare:rwx -m d:g:sambashare:rwx -m u:10001:rwx -m d:u:10001:rwx "$SMB_DIR" 2>/dev/null || true
  fi
done

echo "==> [4/6] Opening UFW firewall ports (Samba, ONLYOFFICE, Wazuh, RustDesk, Guacamole)..."
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  for rule in 137/udp 138/udp 139/tcp 445/tcp 8086/tcp 8443/tcp 55000/tcp 1514/tcp 1515/tcp 8085/tcp 21115/tcp 21116/tcp 21116/udp 21117/tcp 21118/tcp 21119/tcp; do
    ufw allow "$rule" >/dev/null 2>&1 || true
  done
fi

echo "==> [5/6] Installing & starting Northstar Host Bridge daemon (northstar-updater.service)..."
mkdir -p /run/northstar-updater
chmod 755 /run/northstar-updater
chmod +x "$INSTALL_DIR/northstar-updater.py" 2>/dev/null || true

cat > /etc/systemd/system/northstar-updater.service <<EOF
[Unit]
Description=Northstar IT Host Bridge & Auto-Updater (KVM, Samba NAS, Wazuh, Docker, SSL)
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

echo "==> [6/6] Recreating Northstar web (Nginx) & app containers for ONLYOFFICE iframe & Host Bridge..."
if [[ -f "$INSTALL_DIR/compose.yaml" ]] && command -v docker >/dev/null 2>&1; then
  (cd "$INSTALL_DIR" && docker compose up -d app && docker compose up -d --force-recreate web) || true
fi

sleep 1
echo
echo "======================================================================"
echo "  LIVE UBUNTU SERVER HEALTH REPORT"
echo "======================================================================"
python3 - <<'PYCHK'
import json, shutil, socket, subprocess, sys, time
sock_path = "/run/northstar-updater/updater.sock"
def ipc(payload):
    for _ in range(8):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(6)
            s.connect(sock_path)
            s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            raw = s.recv(65536).decode("utf-8", errors="ignore").strip()
            s.close()
            return json.loads(raw or "{}")
        except Exception:
            time.sleep(0.5)
    return {"ok": False}

kvm = ipc({"action": "kvm_info"})
nas = ipc({"action": "nas_smb_diagnose"})
oo = ipc({"action": "onlyoffice_manage", "op": "status"})
wz = ipc({"action": "wazuh_manage", "op": "status"})
rd = ipc({"action": "remotedesk_manage", "op": "status"})

print(f"  1. Host Bridge Socket : {'ONLINE' if kvm.get('ok') else 'OFFLINE'} ({sock_path})")
print(f"  2. QEMU-KVM / libvirt : {'READY' if kvm.get('available') else 'NOT INSTALLED'} (vCPU={kvm.get('cpuCores',0)}, KVM Accel={kvm.get('kvmHardwareAccel')})")
print(f"  3. Samba SMB Server   : smbd={'RUNNING' if nas.get('sambaRunning') else 'STOPPED'} | Port 445={'OPEN' if nas.get('port445Open') else 'CLOSED'} | SMB Users={nas.get('smbUsers') or 'NONE (create in Northstar NAS!)'}")
print(f"  4. ONLYOFFICE Docker  : {'RUNNING' if oo.get('running') else 'STOPPED (start in Cloud Drive or: docker compose --profile onlyoffice up -d)'}")
print(f"  5. Wazuh SIEM (:8443) : {'RUNNING' if wz.get('running') else 'STANDBY (click Deploy Official Wazuh Docker in Endpoint module)'}")
print(f"  6. RustDesk/Guacamole : rustdesk={'RUNNING' if rd.get('rustdeskRunning') else 'STANDBY'} | guacamole={'RUNNING' if rd.get('guacamoleRunning') else 'STANDBY'}")
if not kvm.get("ok"):
    print("  [WARN] Check: journalctl -u northstar-updater -n 40")
    sys.exit(1)
PYCHK
echo "======================================================================"
