"""Enterprise Infrastructure Operations Suite for Northstar / Shree IT Asset Intelligence.

Implements:
  0. Per-User 4-Digit Numeric App-Lock PIN (strictly 4 digits, no passkey/keyword)
  1. PXE Boot & OS Deployment Server (ISO uploads, dynamic iPXE menu, MAC profiles, autoinstall)
  2. Remote Desk (Official RustDesk OSS LAN Server + License-Safe In-Browser LAN Viewer / Guacamole)
  3. Endpoint Security (Official Wazuh Manager API + Active Response + Agent/Asset Correlation)
  4. QEMU-KVM Native Ubuntu Virtualization Console (via northstar-updater host bridge)
  5. High-Availability (HA) Cluster & Real-Time Replication + Multi-Module Upstream Auto-Updater
  6. Cross-Platform Live Web SSH Terminal (Paramiko PTY + SSE live stream + SFTP + Encrypted Profiles)
"""

import base64
import hashlib
import hmac
import io
import json
import os
import queue
import re
import secrets
import shutil
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Response, abort, jsonify, request, send_from_directory, session
try:
    from flask import stream_with_context  # type: ignore
except ImportError:
    def stream_with_context(gen):
        return gen
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

try:
    import paramiko  # type: ignore
except Exception:  # pragma: no cover
    paramiko = None


INFRA_MODULE_IDS = ("pxe", "remotedesk", "endpoint", "kvm", "ssh", "cluster")
PIN_PROTECTED_MODULES = ("pxe", "remotedesk", "endpoint", "kvm", "ssh", "cluster")
ALL_LOCKABLE_MODULES = (
    "overview", "assets", "data_center", "surveillance", "tickets", "messages", "tasks",
    "ad", "printers", "pxe", "remotedesk", "endpoint", "kvm", "ssh", "cluster", "nas", "docs", "migration",
    "visitors", "gatepass", "maintenance", "ageing", "parts", "users", "departments",
    "factories", "software", "firmware", "credentials", "network", "networkmap",
    "snmp", "notifications", "reports", "valuation", "billing", "backups", "settings",
)
_PIN_MODULE_ALIASES = {
    "dashboard": "overview",
    "datacenter": "data_center",
    "monitoring": "network",
    "ticketing": "tickets",
}
_PIN_RE = re.compile(r"^\d{4}$")
_ACT_CODE_RE = re.compile(r"^\d{6}$")
_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}([:\-][0-9a-fA-F]{2}){5}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\- ]{0,79}$")


def _norm_pin_module(name):
    raw = str(name or "").strip().lower()
    return _PIN_MODULE_ALIASES.get(raw, raw)


def _default_pin_policy():
    return {
        "lockedModules": list(PIN_PROTECTED_MODULES),
        "readOnlyMode": "all",          # "all" | "write_only" | "block_readonly"
        "antiHijackMode": "all_users",  # "all_users" | "admins_only" | "off"
        "autoLockMinutes": 30,
        "codeTtlMinutes": 15,
        "updatedAt": "",
        "updatedBy": "",
    }


def _normalize_pin_policy(raw):
    d = _default_pin_policy()
    if not isinstance(raw, dict):
        return d
    if isinstance(raw.get("lockedModules"), list):
        seen = []
        for m in raw["lockedModules"]:
            nm = _norm_pin_module(m)
            if nm in ALL_LOCKABLE_MODULES and nm not in seen:
                seen.append(nm)
        d["lockedModules"] = seen
    rm = str(raw.get("readOnlyMode") or "all").strip().lower()
    d["readOnlyMode"] = rm if rm in ("all", "write_only", "block_readonly") else "all"
    ah = str(raw.get("antiHijackMode") or "all_users").strip().lower()
    d["antiHijackMode"] = ah if ah in ("all_users", "admins_only", "off") else "all_users"
    try:
        d["autoLockMinutes"] = max(5, min(240, int(raw.get("autoLockMinutes") or 30)))
    except Exception:
        d["autoLockMinutes"] = 30
    try:
        d["codeTtlMinutes"] = max(5, min(120, int(raw.get("codeTtlMinutes") or 15)))
    except Exception:
        d["codeTtlMinutes"] = 15
    d["updatedAt"] = str(raw.get("updatedAt") or "")
    d["updatedBy"] = str(raw.get("updatedBy") or "")
    return d

# Active in-memory 4-digit PIN unlock cache: (sid, ukey) -> unlocked_until epoch
_INFRA_PIN_LOCK = threading.Lock()
_INFRA_PIN_SESSIONS = {}

# Active live Paramiko SSH sessions: session_id -> dict
_SSH_LOCK = threading.Lock()
_SSH_SESSIONS = {}

# Background cluster sync / auto-update thread control
_BG_STARTED = False
_BG_LOCK = threading.Lock()


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ukey(val):
    return str(val or "").strip().casefold()


def _clean_mac(raw):
    s = re.sub(r"[^0-9a-fA-F]", "", str(raw or ""))
    if len(s) != 12:
        return ""
    return ":".join(s[i : i + 2].lower() for i in range(0, 12, 2))


def _derive_enc_key(app_secret, purpose):
    return hashlib.sha256(f"{app_secret}|infra-suite|{purpose}".encode("utf-8")).digest()


def _enc_secret(app_secret, purpose, plaintext):
    plain = str(plaintext or "")
    if not plain:
        return ""
    key = _derive_enc_key(app_secret, purpose)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plain.encode("utf-8"), purpose.encode("utf-8"))
    return "enc1:" + base64.b64encode(nonce + ct).decode("ascii")


def _dec_secret(app_secret, purpose, blob):
    s = str(blob or "")
    if not s:
        return ""
    if not s.startswith("enc1:"):
        return s
    try:
        raw = base64.b64decode(s[5:])
        nonce, ct = raw[:12], raw[12:]
        key = _derive_enc_key(app_secret, purpose)
        return AESGCM(key).decrypt(nonce, ct, purpose.encode("utf-8")).decode("utf-8")
    except Exception:
        return ""


def _hash_pin(pin, salt_b64):
    salt = base64.b64decode(salt_b64.encode("ascii"))
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, 120_000)
    return base64.b64encode(dk).decode("ascii")


def _get_state_doc(conn, key, default_val):
    row = conn.execute("SELECT value FROM app_state WHERE key=%s", (key,)).fetchone()
    val = row[0] if row else None
    if isinstance(default_val, dict):
        return dict(val) if isinstance(val, dict) else dict(default_val)
    if isinstance(default_val, list):
        return list(val) if isinstance(val, list) else list(default_val)
    return val if val is not None else default_val


def _save_state_doc(conn, key, val):
    conn.execute(
        "INSERT INTO app_state(key, value, updated_at) VALUES(%s, %s::jsonb, now()) "
        "ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()",
        (key, json.dumps(val)),
    )


def _detect_host_ip(fallback="127.0.0.1"):
    try:
        host_url = str(getattr(request, "host_url", "") or "")
        parsed = urllib.parse.urlparse(host_url)
        if parsed.hostname and parsed.hostname not in ("localhost", "127.0.0.1"):
            return parsed.hostname
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return fallback


def _default_pxe_doc():
    return {
        "config": {
            "enabled": False,
            "mode": "proxydhcp",  # proxydhcp (safe alongside existing DHCP) | full_dhcp
            "interface": "eth0",
            "serverIp": "",
            "subnetRange": "192.168.130.0",
            "dhcpStart": "",
            "dhcpEnd": "",
            "bootTimeoutSec": 20,
            "uefiEnabled": True,
            "biosEnabled": True,
            "defaultImageId": "",
            "httpBaseUrl": "",
            "updatedAt": "",
        },
        "images": [
            {
                "id": "pxe-ubuntu-2404",
                "name": "Ubuntu 24.04 LTS Server (Netboot / ISO)",
                "osFamily": "ubuntu",
                "arch": "x86_64",
                "filename": "",
                "fileSize": 0,
                "sha256": "",
                "kernelPath": "casper/vmlinuz",
                "initrdPath": "casper/initrd",
                "bootArgs": "ip=dhcp cloud-config-url=/dev/null autoinstall",
                "unattendedScript": "#cloud-config\nautoinstall:\n  version: 1\n  locale: en_US.UTF-8\n  ssh:\n    install-server: true\n",
                "enabled": True,
                "bootOrder": 1,
                "uploaded": False,
                "createdAt": _now_iso(),
            },
            {
                "id": "pxe-win11-winpe",
                "name": "Windows 11 / 10 Network Install (WinPE wimboot)",
                "osFamily": "windows",
                "arch": "x86_64",
                "filename": "",
                "fileSize": 0,
                "sha256": "",
                "kernelPath": "wimboot",
                "initrdPath": "sources/boot.wim",
                "bootArgs": "gui",
                "unattendedScript": "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<unattend xmlns=\"urn:schemas-microsoft-com:unattend\"></unattend>\n",
                "enabled": True,
                "bootOrder": 2,
                "uploaded": False,
                "createdAt": _now_iso(),
            },
        ],
        "hosts": [],
        "bootLogs": [],
    }


def _default_remotedesk_doc():
    return {
        "config": {
            "enabled": True,
            "engineMode": "hybrid",  # hybrid (RustDesk OSS LAN + Browser Guacamole/VNC-RDP) | rustdesk_only | browser_only
            "rustdeskHost": "",
            "idPort": 21116,
            "relayPort": 21117,
            "publicKey": "",
            "rustdeskWebUrl": "",  # Optional user-licensed RustDesk Web URL if user owns Pro license
            "guacamoleUrl": "",    # Official Apache Guacamole (Apache-2.0) LAN URL e.g. http://<host>:8085/guacamole
            "browserProxyPath": "/guacamole/",
            "autoRegisterToken": secrets.token_urlsafe(24),
            "defaultProtocol": "rdp",  # rdp | vnc | rustdesk
            "requireApproval": False,
            "lanOnly": True,
            "updatedAt": "",
        },
        "peers": [],
        "sessions": [],
    }


def _default_wazuh_doc():
    return {
        "config": {
            "enabled": False,
            "managerHost": "",
            "apiUrl": "https://127.0.0.1:55000",
            "dashboardUrl": "",  # e.g. https://<host>:8443
            "apiUser": "wazuh-wui",
            "apiPasswordEnc": "",
            "verifyTls": False,
            "clusterRole": "master",
            "syncIntervalSec": 120,
            "lastSyncAt": "",
            "lastSyncStatus": "Not connected yet",
        },
        "agents": [],
        "alerts": [],
        "policies": [
            {"id": "pol-usb-audit", "name": "USB Storage Device Audit & Control", "action": "usb-audit", "enabled": True, "scope": "All Workstations"},
            {"id": "pol-fim-sys", "name": "File Integrity Monitoring (FIM) Critical Paths", "action": "syscheck", "enabled": True, "scope": "All Servers & PCs"},
            {"id": "pol-fw-drop", "name": "Active Response — Block Brute-Force IPs", "action": "firewall-drop", "enabled": True, "scope": "Servers & AD DCs"},
        ],
        "actionLogs": [],
    }


def _default_kvm_doc():
    return {
        "config": {
            "enabled": True,
            "libvirtUri": "qemu:///system",
            "defaultBridge": "br0",
            "storagePool": "default",
            "isoDir": "/opt/northstar-it/uploads/pxe_images",
            "vncWsBaseUrl": "",
            "haSyncIntervalMin": 15,
            "autoStartFailoverVms": True,
            "updatedAt": "",
        },
        "hostInfo": {
            "kvmAvailable": False,
            "libvirtConnected": False,
            "cpuCores": 0,
            "ramTotalMb": 0,
            "ramFreeMb": 0,
            "storageFreeGb": 0,
            "bridges": ["virbr0"],
            "checkedAt": "",
        },
        "vms": [],
        "isos": [],
        "replicaMap": {},  # vm_name -> { enabled: bool, peerId, lastSyncedAt, status, diskSizeGb }
    }


def _default_ssh_doc():
    return {
        "profiles": [],
        "snippets": [
            {"id": "snip-sys", "name": "System Health & Uptime", "os": "linux", "cmd": "uptime && free -h && df -h /"},
            {"id": "snip-docker", "name": "Docker Containers Status", "os": "linux", "cmd": "docker ps --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'"},
            {"id": "snip-ports", "name": "Listening Network Ports", "os": "linux", "cmd": "ss -tulnp | head -n 30"},
            {"id": "snip-win", "name": "Windows System Info", "os": "windows", "cmd": "systeminfo | findstr /B /C:\"OS Name\" /C:\"OS Version\" /C:\"System Boot Time\""},
            {"id": "snip-sw", "name": "Switch Interface Brief", "os": "network", "cmd": "show interfaces brief"},
        ],
        "auditLogs": [],
    }


def _default_cluster_doc(app_secret=""):
    return {
        "nodeId": "node-" + hashlib.sha256((socket.gethostname() + "|" + str(app_secret[:8])).encode()).hexdigest()[:8],
        "nodeName": socket.gethostname() or "Northstar-Node-1",
        "role": "standalone",  # standalone | primary | replica
        "clusterId": "",
        "clusterSecretEnc": "",
        "primaryUrl": "",
        "vipAddress": "",
        "vipInterface": "eth0",
        "vrid": 51,
        "heartbeatIntervalSec": 5,
        "failoverThresholdSec": 15,
        "syncRev": 1,
        "state": "healthy",  # healthy | syncing | failover_active | degraded
        "lastSyncAt": "",
        "lastReconcileAt": "",
        "peers": [],
        "modulesReplicate": {
            "northstar": True,
            "pxe": True,
            "remotedesk": True,
            "wazuh": True,
            "kvm": True,
            "ssh": True,
        },
        "syncLogs": [],
        "autoUpdate": {
            "enabled": True,
            "notifyOnly": True,
            "checkIntervalHours": 6,
            "maintenanceWindow": "02:00-04:00",
            "lastCheckedAt": "",
            "modules": {
                "northstar": {"label": "Northstar Core", "image": "northstar-app", "current": "latest", "latest": "latest", "updateAvailable": False, "etaMin": 3, "status": "up_to_date"},
                "pxe": {"label": "PXE Boot Server (dnsmasq/iPXE)", "image": "alpine:3.21", "current": "3.21", "latest": "3.21", "updateAvailable": False, "etaMin": 1, "status": "up_to_date"},
                "rustdesk": {"label": "RustDesk OSS Server (hbbs/hbbr)", "image": "rustdesk/rustdesk-server:latest", "current": "latest", "latest": "latest", "updateAvailable": False, "etaMin": 2, "status": "up_to_date"},
                "guacamole": {"label": "Apache Guacamole Browser Remote", "image": "guacamole/guacamole:latest", "current": "latest", "latest": "latest", "updateAvailable": False, "etaMin": 2, "status": "up_to_date"},
                "wazuh": {"label": "Wazuh Endpoint Security Stack", "image": "wazuh/wazuh-manager:4.11.2", "current": "4.11.2", "latest": "4.11.2", "updateAvailable": False, "etaMin": 5, "status": "up_to_date"},
                "kvm": {"label": "QEMU-KVM / libvirt (Ubuntu)", "image": "ubuntu-apt:qemu-kvm", "current": "host-apt", "latest": "host-apt", "updateAvailable": False, "etaMin": 3, "status": "up_to_date"},
            },
        },
    }


def _build_ipxe_script(pxe_doc, base_url, mac_filter=""):
    cfg = pxe_doc.get("config") or {}
    images = [img for img in (pxe_doc.get("images") or []) if img.get("enabled", True)]
    images.sort(key=lambda x: int(x.get("bootOrder") or 99))
    timeout_ms = max(3, min(120, int(cfg.get("bootTimeoutSec") or 20))) * 1000
    base = (cfg.get("httpBaseUrl") or base_url or "http://127.0.0.1:8848").rstrip("/")
    default_id = str(cfg.get("defaultImageId") or "")

    # Check MAC-pinned host auto-boot first
    if mac_filter:
        mc = _clean_mac(mac_filter)
        for h in pxe_doc.get("hosts") or []:
            if _clean_mac(h.get("mac")) == mc and h.get("enabled", True) and h.get("imageId"):
                default_id = str(h["imageId"])
                timeout_ms = 2000
                break

    lines = [
        "#!ipxe",
        "set menu-timeout " + str(timeout_ms),
        "set submenu-timeout ${menu-timeout}",
        "isset ${menu-default} || set menu-default " + (default_id or "local"),
        "",
        ":start",
        "menu Swarnshilp / Northstar PXE Network Boot Server (${platform}/${buildarch})",
        "item --gap --             ------------------------- OS Deployment Images -------------------------",
    ]
    for img in images:
        iid = re.sub(r"[^A-Za-z0-9_-]", "", str(img.get("id") or "img"))
        nm = str(img.get("name") or iid).replace("\n", " ")[:90]
        arch = str(img.get("arch") or "x86_64")
        lines.append(f"item {iid}   {nm} [{arch}]")
    lines.extend([
        "item --gap --             ------------------------- Local & Utilities ----------------------------",
        "item local   Boot from Local Hard Drive (Exit PXE)",
        "item shell   Drop to iPXE Diagnostic Shell",
        "item reboot  Reboot Workstation",
        "choose --timeout ${menu-timeout} --default ${menu-default} selected || goto cancel",
        "goto ${selected}",
        "",
    ])
    for img in images:
        iid = re.sub(r"[^A-Za-z0-9_-]", "", str(img.get("id") or "img"))
        fname = str(img.get("filename") or "").strip()
        os_fam = str(img.get("osFamily") or "ubuntu").lower()
        kpath = str(img.get("kernelPath") or "vmlinuz").lstrip("/")
        ipath = str(img.get("initrdPath") or "initrd").lstrip("/")
        bargs = str(img.get("bootArgs") or "").strip()
        iso_url = f"{base}/pxe/boot/{iid}/{urllib.parse.quote(fname)}" if fname else f"{base}/pxe/boot/{iid}/image.iso"
        auto_url = f"{base}/pxe/autoinstall/{iid}"
        lines.append(f":{iid}")
        lines.append(f"echo Booting {img.get('name') or iid} from {base} ...")
        if os_fam == "windows":
            lines.append(f"kernel {base}/pxe/boot/{iid}/wimboot || goto failed")
            lines.append(f"initrd {base}/pxe/boot/{iid}/boot/bcd BCD ||")
            lines.append(f"initrd {base}/pxe/boot/{iid}/boot/boot.sdi boot.sdi ||")
            lines.append(f"initrd {base}/pxe/boot/{iid}/{ipath} boot.wim || goto failed")
            lines.append("boot || goto failed")
        elif fname.lower().endswith(".iso") and not img.get("extracted"):
            lines.append(f"sanboot --no-describe --drive 0x80 {iso_url} || goto failed")
        else:
            extra = f" ds=nocloud-net;s={auto_url}/" if os_fam == "ubuntu" else ""
            lines.append(f"kernel {base}/pxe/boot/{iid}/{kpath} {bargs}{extra} initrd={Path(ipath).name} || goto failed")
            lines.append(f"initrd {base}/pxe/boot/{iid}/{ipath} || goto failed")
            lines.append("boot || goto failed")
        lines.append("")
    lines.extend([
        ":local",
        "exit",
        ":shell",
        "shell",
        ":reboot",
        "reboot",
        ":cancel",
        "exit",
        ":failed",
        "echo Boot failed! Press any key to return to menu...",
        "prompt",
        "goto start",
        "",
    ])
    return "\n".join(lines)


def _wazuh_api_call(cfg, app_secret, method, endpoint, body=None, timeout=8):
    api_url = str(cfg.get("apiUrl") or "").strip().rstrip("/")
    if not api_url:
        return False, {"error": "Wazuh Manager API URL is not configured."}
    api_user = str(cfg.get("apiUser") or "wazuh-wui").strip()
    api_pwd = _dec_secret(app_secret, "wazuh-api", cfg.get("apiPasswordEnc") or "")
    if not api_pwd:
        return False, {"error": "Wazuh API password is not set."}
    ctx = ssl.create_default_context()
    if not cfg.get("verifyTls", False):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    # 1. Obtain JWT token
    auth_b64 = base64.b64encode(f"{api_user}:{api_pwd}".encode("utf-8")).decode("ascii")
    req_tok = urllib.request.Request(
        f"{api_url}/security/user/authenticate?raw=true",
        method="POST",
        headers={"Authorization": f"Basic {auth_b64}"},
    )
    try:
        with urllib.request.urlopen(req_tok, timeout=timeout, context=ctx) as resp:
            token = resp.read().decode("utf-8").strip()
    except Exception as exc:
        return False, {"error": f"Wazuh Manager auth failed: {exc}"}

    # 2. Execute API endpoint
    data_bytes = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if data_bytes is not None:
        headers["Content-Type"] = "application/json"
    req_api = urllib.request.Request(
        f"{api_url}/{endpoint.lstrip('/')}",
        data=data_bytes,
        method=method.upper(),
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req_api, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8")
            return True, json.loads(raw or "{}")
    except urllib.error.HTTPError as he:
        err_txt = he.read().decode("utf-8", errors="ignore")[:400]
        return False, {"error": f"Wazuh API HTTP {he.code}: {err_txt}"}
    except Exception as exc:
        return False, {"error": f"Wazuh API call failed: {exc}"}


def _sign_cluster_payload(secret_plain, payload_bytes):
    return hmac.new(secret_plain.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()


def _http_json(url, method="GET", payload=None, headers=None, timeout=10, verify_tls=False):
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Accept": "application/json", "X-Requested-With": "NorthstarIT"}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw or "{}")
    except urllib.error.HTTPError as he:
        try:
            body = json.loads(he.read().decode("utf-8", errors="ignore") or "{}")
        except Exception:
            body = {"error": f"HTTP {he.code}"}
        return he.code, body
    except Exception as exc:
        return 0, {"error": str(exc)}


def register_infra_routes(app, deps):
    """Register all 7 enterprise infrastructure subsystems onto Flask `app`."""
    db_fn = deps["db"]
    signed_in = deps["signed_in"]
    admin_required = deps["admin_required"]
    updater_ipc = deps["updater_ipc"]
    record_notification = deps["record_notification"]
    upload_dir = Path(deps["upload_dir"])
    app_secret = str(deps["app_secret"])
    app_dir = Path(deps["app_dir"])
    setup_complete_fn = deps["setup_complete"]
    module_perms_fn = deps.get("module_permissions_for")

    pxe_dir = upload_dir / "pxe_images"
    kvm_iso_dir = upload_dir / "kvm_isos"
    for _d in (pxe_dir, kvm_iso_dir):
        try:
            _d.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass

    def _current_user_key():
        prof = session.get("profile") or {}
        return _ukey(prof.get("username") or prof.get("id") or prof.get("name") or "")

    def _current_sid():
        return str(session.get("sid") or session.get("username") or _current_user_key() or "anon")

    def _get_pin_policy(conn):
        raw = _get_state_doc(conn, "infra_pin_policy", None)
        return _normalize_pin_policy(raw)

    def _user_grant_for_module(profile, mod_id):
        if session.get("is_admin") or (isinstance(profile, dict) and profile.get("role") == "Administrator"):
            return "write"
        if not isinstance(profile, dict):
            return "none"
        canon = _norm_pin_module(mod_id)
        perm_key = "network" if canon == "networkmap" else canon
        if callable(module_perms_fn):
            perms = module_perms_fn(profile)
            if perm_key in perms:
                return perms[perm_key]
        if canon in ("messages", "settings"):
            return "read" if profile.get("role") == "Viewer" else "write"
        if canon == "backups":
            return "none"
        return "read" if profile.get("role") == "Viewer" else "write"

    def _has_any_enrolled_admin(conn, doc):
        by_u = doc.get("byUser") or {}
        users = _get_state_doc(conn, "manual_users", [])
        admin_keys = {
            _ukey(u.get("username") or u.get("id") or "")
            for u in users
            if isinstance(u, dict) and u.get("enabled", True) and u.get("role") == "Administrator"
        }
        return any(bool((by_u.get(ak) or {}).get("pinHash")) for ak in admin_keys if ak)

    def _needs_activation_code(conn, doc, policy, ukey, profile):
        u_cfg = (doc.get("byUser") or {}).get(ukey) or {}
        if u_cfg.get("pinHash"):
            return False, False  # already enrolled
        mode = policy.get("antiHijackMode") or "all_users"
        if mode == "off":
            return False, False
        is_adm = bool(session.get("is_admin") or (isinstance(profile, dict) and profile.get("role") == "Administrator"))
        any_adm_pin = _has_any_enrolled_admin(conn, doc)
        if not any_adm_pin and is_adm:
            # First-ever Administrator bootstrap: allow creating initial 4-digit PIN once!
            return False, True
        if mode == "all_users":
            return True, False
        if mode == "admins_only":
            return is_adm, False
        return False, False

    def _emit_pin_security_alert(conn, title, body, level="critical", event_slug="alert"):
        try:
            record_notification(conn, {
                "eventKey": f"pin-sec:{event_slug}:{uuid.uuid4().hex[:8]}",
                "kind": "pin_security",
                "level": level,
                "title": title[:160],
                "body": body[:320],
                "targetView": "settings",
                "createdAt": _now_iso(),
            })
        except Exception:
            pass

    def _is_pin_unlocked(conn, ukey, sid):
        doc = _get_state_doc(conn, "infra_pin_configs", {"byUser": {}})
        u_cfg = (doc.get("byUser") or {}).get(ukey) or {}
        if not u_cfg.get("pinHash"):
            return False, False, u_cfg, doc
        if u_cfg.get("mustChangePin"):
            return False, True, u_cfg, doc
        now_ts = time.time()
        with _INFRA_PIN_LOCK:
            exp = float(_INFRA_PIN_SESSIONS.get((sid, ukey), 0) or 0)
            if exp > now_ts:
                return True, True, u_cfg, doc
        return False, True, u_cfg, doc

    def _require_pin_unlocked(conn, module_name="", write=False, force_always=False):
        ukey = _current_user_key()
        sid = _current_sid()
        profile = session.get("profile") or {}
        policy = _get_pin_policy(conn)
        canon = _norm_pin_module(module_name)
        if not force_always:
            locked_mods = policy.get("lockedModules") or []
            if canon and canon not in locked_mods:
                return None
            grant = _user_grant_for_module(profile, canon) if canon else "write"
            if grant == "read" and not write:
                ro_mode = policy.get("readOnlyMode") or "all"
                if ro_mode == "write_only":
                    return None
                if ro_mode == "block_readonly":
                    return jsonify(
                        error="Read-only users cannot access PIN-locked modules under current Administrator security policy.",
                        code="pin_readonly_blocked",
                        module=canon,
                    ), 403

        unlocked, configured, u_cfg, doc = _is_pin_unlocked(conn, ukey, sid)
        if not configured:
            act_req, bootstrap = _needs_activation_code(conn, doc, policy, ukey, profile)
            return jsonify(
                error=(
                    "Admin 1-Time 6-Digit Activation Code required before creating your 4-digit PIN (Anti-Hijack protection active)."
                    if act_req
                    else "Set up your personal 4-digit numeric PIN before accessing this module."
                ),
                code="infra_pin_required",
                hasPin=False,
                pinSetupRequired=True,
                pinRequired=True,
                activationRequired=act_req,
                bootstrapAdmin=bootstrap,
                module=canon,
            ), 423
        if u_cfg.get("mustChangePin"):
            return jsonify(
                error="Enter your temporary 4-digit PIN and change it to your own private 4-digit PIN.",
                code="infra_pin_required",
                hasPin=True,
                mustChangePin=True,
                pinRequired=True,
                module=canon,
            ), 423
        if not unlocked:
            return jsonify(
                error="4-digit App-Lock PIN required to access this module.",
                code="infra_pin_required",
                hasPin=True,
                pinRequired=True,
                module=canon,
            ), 423
        return None

    def _effective_locked_modules_for_user(policy, profile):
        locked = list(policy.get("lockedModules") or [])
        ro_mode = policy.get("readOnlyMode") or "all"
        eff_lock = []
        blocked_ro = []
        for m in locked:
            g = _user_grant_for_module(profile, m)
            if g == "read":
                if ro_mode == "write_only":
                    continue
                if ro_mode == "block_readonly":
                    blocked_ro.append(m)
                    continue
            eff_lock.append(m)
        return eff_lock, blocked_ro

    # =========================================================================
    # 0. PER-USER 4-DIGIT NUMERIC APP-LOCK PIN, MODULE POLICY & ANTI-HIJACK
    # =========================================================================

    @app.get("/api/infra/pin/status")
    @signed_in
    def infra_pin_status():
        ukey = _current_user_key()
        sid = _current_sid()
        profile = session.get("profile") or {}
        with db_fn() as conn:
            unlocked, configured, u_cfg, doc = _is_pin_unlocked(conn, ukey, sid)
            policy = _get_pin_policy(conn)
            act_req, bootstrap = _needs_activation_code(conn, doc, policy, ukey, profile)
        locked_until = float(u_cfg.get("lockedUntil") or 0)
        cooldown = max(0, int(locked_until - time.time()))
        eff_lock, blocked_ro = _effective_locked_modules_for_user(policy, profile)
        has_pending_code = bool(u_cfg.get("activationCodeHash")) and float(u_cfg.get("activationCodeExpiresAt") or 0) > time.time()
        return jsonify(
            ok=True,
            hasPin=configured,
            configured=configured,
            unlocked=unlocked if configured else False,
            mustChangePin=bool(u_cfg.get("mustChangePin")),
            activationRequired=act_req,
            bootstrapAdmin=bootstrap,
            hasPendingActivationCode=has_pending_code,
            autoLockMinutes=int(policy.get("autoLockMinutes") or u_cfg.get("autoLockMinutes") or 30),
            lockedModules=policy.get("lockedModules") or [],
            effectiveLockedModules=eff_lock,
            blockedReadOnlyModules=blocked_ro,
            readOnlyMode=policy.get("readOnlyMode") or "all",
            antiHijackMode=policy.get("antiHijackMode") or "all_users",
            failedAttempts=int(u_cfg.get("failedAttempts") or 0),
            cooldownSeconds=cooldown,
            username=ukey,
        )

    @app.get("/api/infra/pin/policy")
    @signed_in
    def infra_pin_get_policy():
        profile = session.get("profile") or {}
        with db_fn() as conn:
            policy = _get_pin_policy(conn)
        eff_lock, blocked_ro = _effective_locked_modules_for_user(policy, profile)
        return jsonify(
            ok=True,
            policy=policy,
            allModules=list(ALL_LOCKABLE_MODULES),
            effectiveLockedModules=eff_lock,
            blockedReadOnlyModules=blocked_ro,
        )

    @app.put("/api/infra/pin/policy")
    @admin_required
    def infra_pin_save_policy():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "settings", write=True, force_always=True)
            if guard:
                return guard
            cur = _get_pin_policy(conn)
            merged = dict(cur)
            if "lockedModules" in body and isinstance(body["lockedModules"], list):
                merged["lockedModules"] = body["lockedModules"]
            if "readOnlyMode" in body:
                merged["readOnlyMode"] = body["readOnlyMode"]
            if "antiHijackMode" in body:
                merged["antiHijackMode"] = body["antiHijackMode"]
            if "autoLockMinutes" in body:
                merged["autoLockMinutes"] = body["autoLockMinutes"]
            if "codeTtlMinutes" in body:
                merged["codeTtlMinutes"] = body["codeTtlMinutes"]
            norm = _normalize_pin_policy(merged)
            norm["updatedAt"] = _now_iso()
            norm["updatedBy"] = _current_user_key()
            _save_state_doc(conn, "infra_pin_policy", norm)
        return jsonify(ok=True, policy=norm)

    # ── Wave 29: Dynamic SSH Button Visibility Policy per Device Category (Current + Future) ──
    DEFAULT_SSH_ENABLED_CATEGORIES = [
        "Server", "Desktop", "Laptop", "Workstation", "VM",
        "Network", "Switch", "Router", "Firewall", "Access point",
    ]
    BUILTIN_SSH_CATEGORY_CATALOG = [
        "Server", "Desktop", "Laptop", "Workstation", "VM",
        "Network", "Switch", "Router", "Firewall", "Access point",
        "NAS / Storage", "Server / Network Rack", "CCTV", "NVR", "DVR", "Surveillance",
        "Printer", "Mobile", "Tablet", "Biometric",
    ]

    def _normalize_ssh_visibility(raw) -> dict:
        d = raw if isinstance(raw, dict) else {}
        if "enabledCategories" in d and isinstance(d["enabledCategories"], list):
            seen = set()
            enabled = []
            for x in d["enabledCategories"]:
                s = str(x or "").strip()[:60]
                if s and s.casefold() not in seen:
                    seen.add(s.casefold())
                    enabled.append(s)
        else:
            enabled = list(DEFAULT_SSH_ENABLED_CATEGORIES)
        custom = []
        c_seen = set()
        for x in (d.get("customCategories") or []):
            s = str(x or "").strip()[:60]
            if s and s.casefold() not in c_seen:
                c_seen.add(s.casefold())
                custom.append(s)
        return {
            "enabledCategories": enabled,
            "customCategories": custom,
            "requireIp": bool(d.get("requireIp", True)),
            "updatedAt": str(d.get("updatedAt") or ""),
            "updatedBy": str(d.get("updatedBy") or ""),
        }

    def _collect_dynamic_device_categories(conn, policy: dict) -> list[str]:
        seen = {}
        def _add(val):
            s = str(val or "").strip()[:60]
            if s and s.casefold() not in seen:
                seen[s.casefold()] = s

        for c in BUILTIN_SSH_CATEGORY_CATALOG:
            _add(c)
        settings = _get_state_doc(conn, "settings", {})
        if isinstance(settings, dict):
            for c in (settings.get("assetTypes") or []):
                _add(c)
            sub_map = settings.get("assetSubcategories") or {}
            if isinstance(sub_map, dict):
                for cat_k, sub_list in sub_map.items():
                    _add(cat_k)
                    if isinstance(sub_list, list):
                        for sub in sub_list:
                            _add(sub.get("name") if isinstance(sub, dict) else sub)
            for c in (settings.get("assetCategories") or settings.get("categories") or []):
                if isinstance(c, dict):
                    _add(c.get("name") or c.get("label") or c.get("id"))
                    for sub in (c.get("subtypes") or c.get("subcategories") or []):
                        _add(sub.get("name") if isinstance(sub, dict) else sub)
                else:
                    _add(c)
        assets = _get_state_doc(conn, "assets", [])
        if isinstance(assets, list):
            for a in assets:
                if not isinstance(a, dict):
                    continue
                _add(a.get("type"))
                _add(a.get("subtype"))
        for c in (policy.get("customCategories") or []):
            _add(c)
        for c in (policy.get("enabledCategories") or []):
            _add(c)
        return list(seen.values())

    @app.get("/api/infra/ssh/visibility")
    @signed_in
    def ssh_get_visibility():
        with db_fn() as conn:
            raw = _get_state_doc(conn, "ssh_visibility_policy", {})
            policy = _normalize_ssh_visibility(raw)
            cats = _collect_dynamic_device_categories(conn, policy)
        return jsonify(ok=True, policy=policy, availableCategories=cats)

    @app.put("/api/infra/ssh/visibility")
    @admin_required
    def ssh_save_visibility():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            cur = _normalize_ssh_visibility(_get_state_doc(conn, "ssh_visibility_policy", {}))
            merged = dict(cur)
            if "enabledCategories" in body and isinstance(body["enabledCategories"], list):
                merged["enabledCategories"] = body["enabledCategories"]
            if "customCategories" in body and isinstance(body["customCategories"], list):
                merged["customCategories"] = body["customCategories"]
            if "requireIp" in body:
                merged["requireIp"] = bool(body["requireIp"])
            norm = _normalize_ssh_visibility(merged)
            norm["updatedAt"] = _now_iso()
            norm["updatedBy"] = _current_user_key()
            _save_state_doc(conn, "ssh_visibility_policy", norm)
            cats = _collect_dynamic_device_categories(conn, norm)
        return jsonify(ok=True, policy=norm, availableCategories=cats)

    @app.get("/api/infra/pin/users")
    @admin_required
    def infra_pin_list_users():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "settings", write=True, force_always=True)
            if guard:
                return guard
            users = _get_state_doc(conn, "manual_users", [])
            doc = _get_state_doc(conn, "infra_pin_configs", {"byUser": {}})
            policy = _get_pin_policy(conn)
            by_u = doc.get("byUser") or {}
            now_ts = time.time()
            rows = []
            for u in users:
                if not isinstance(u, dict) or not u.get("username"):
                    continue
                uk = _ukey(u["username"])
                uc = by_u.get(uk) or {}
                has_pin = bool(uc.get("pinHash"))
                must_chg = bool(uc.get("mustChangePin"))
                code_exp = float(uc.get("activationCodeExpiresAt") or 0)
                code_active = bool(uc.get("activationCodeHash")) and code_exp > now_ts
                if has_pin and must_chg:
                    st = "temp_pin"
                elif has_pin:
                    st = "active"
                elif code_active:
                    st = "code_pending"
                else:
                    st = "unenrolled_blocked" if (policy.get("antiHijackMode") != "off") else "unenrolled_open"
                rows.append({
                    "username": u["username"],
                    "name": u.get("name") or u["username"],
                    "role": u.get("role") or "User",
                    "dept": u.get("dept") or u.get("department") or "",
                    "enabled": u.get("enabled", True) is not False,
                    "status": st,
                    "hasPin": has_pin,
                    "mustChangePin": must_chg,
                    "codeExpiresInSec": max(0, int(code_exp - now_ts)) if code_active else 0,
                    "failedAttempts": int(uc.get("failedAttempts") or 0),
                    "updatedAt": uc.get("updatedAt") or "",
                })
        return jsonify(ok=True, users=rows, antiHijackMode=policy.get("antiHijackMode"))

    @app.post("/api/infra/pin/issue-code")
    @admin_required
    def infra_pin_issue_code():
        body = request.get_json(silent=True) or {}
        target = _ukey(body.get("username") or "")
        if not target:
            return jsonify(error="Target username is required."), 400
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "settings", write=True, force_always=True)
            if guard:
                return guard
            users = _get_state_doc(conn, "manual_users", [])
            t_user = next((u for u in users if isinstance(u, dict) and _ukey(u.get("username")) == target), None)
            if not t_user:
                return jsonify(error=f"User '{target}' not found."), 404
            policy = _get_pin_policy(conn)
            ttl_min = max(5, min(120, int(body.get("ttlMinutes") or policy.get("codeTtlMinutes") or 15)))
            code_plain = f"{secrets.randbelow(1000000):06d}"
            code_salt = base64.b64encode(os.urandom(16)).decode("ascii")
            code_hash = _hash_pin(code_plain, code_salt)
            exp_ts = time.time() + ttl_min * 60
            doc = _get_state_doc(conn, "infra_pin_configs", {"byUser": {}})
            by_u = dict(doc.get("byUser") or {})
            uc = dict(by_u.get(target) or {})
            uc["activationCodeHash"] = code_hash
            uc["activationCodeSalt"] = code_salt
            uc["activationCodeExpiresAt"] = exp_ts
            uc["activationCodeAttempts"] = 0
            uc["activationIssuedBy"] = _current_user_key()
            uc["activationIssuedAt"] = _now_iso()
            by_u[target] = uc
            doc["byUser"] = by_u
            _save_state_doc(conn, "infra_pin_configs", doc)
            _emit_pin_security_alert(
                conn,
                f"PIN Activation Code Issued for {t_user.get('username')}",
                f"Admin {_current_user_key()} issued a single-use 6-digit PIN enrollment code (valid {ttl_min} min) for {t_user.get('name') or target}.",
                level="info",
                event_slug=f"issue-{target}",
            )
        return jsonify(ok=True, username=t_user["username"], activationCode=code_plain, expiresInMinutes=ttl_min)

    @app.post("/api/infra/pin/set-temp-pin")
    @admin_required
    def infra_pin_set_temp_pin():
        body = request.get_json(silent=True) or {}
        target = _ukey(body.get("username") or "")
        temp_pin = str(body.get("tempPin") or body.get("pin") or "").strip()
        if not target:
            return jsonify(error="Target username is required."), 400
        if not _PIN_RE.fullmatch(temp_pin):
            return jsonify(error="Temporary PIN must be strictly 4 numeric digits (0–9)."), 400
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "settings", write=True, force_always=True)
            if guard:
                return guard
            users = _get_state_doc(conn, "manual_users", [])
            t_user = next((u for u in users if isinstance(u, dict) and _ukey(u.get("username")) == target), None)
            if not t_user:
                return jsonify(error=f"User '{target}' not found."), 404
            policy = _get_pin_policy(conn)
            salt_b64 = base64.b64encode(os.urandom(16)).decode("ascii")
            doc = _get_state_doc(conn, "infra_pin_configs", {"byUser": {}})
            by_u = dict(doc.get("byUser") or {})
            by_u[target] = {
                "pinHash": _hash_pin(temp_pin, salt_b64),
                "salt": salt_b64,
                "mustChangePin": True,
                "autoLockMinutes": int(policy.get("autoLockMinutes") or 30),
                "failedAttempts": 0,
                "lockedUntil": 0,
                "activationCodeHash": "",
                "activationCodeSalt": "",
                "activationCodeExpiresAt": 0,
                "provisionedBy": _current_user_key(),
                "updatedAt": _now_iso(),
            }
            doc["byUser"] = by_u
            _save_state_doc(conn, "infra_pin_configs", doc)
            _emit_pin_security_alert(
                conn,
                f"Temporary 4-Digit PIN Assigned: {t_user.get('username')}",
                f"Admin {_current_user_key()} set a temporary 4-digit PIN (forced change on first unlock) for {t_user.get('name') or target}.",
                level="info",
                event_slug=f"temppin-{target}",
            )
        with _INFRA_PIN_LOCK:
            for k in [k for k in _INFRA_PIN_SESSIONS if k[1] == target]:
                _INFRA_PIN_SESSIONS.pop(k, None)
        return jsonify(ok=True, username=t_user["username"], mustChangePin=True)

    @app.post("/api/infra/pin/setup")
    @signed_in
    def infra_pin_setup():
        body = request.get_json(silent=True) or {}
        pin = str(body.get("pin") or "").strip()
        confirm = str(body.get("confirmPin") or body.get("confirm") or pin).strip()
        current_pin = str(body.get("currentPin") or "").strip()
        act_code = re.sub(r"[\s-]+", "", str(body.get("activationCode") or "")).strip()

        if not _PIN_RE.fullmatch(pin):
            return jsonify(error="PIN must be strictly 4 numeric digits (0–9). No letters or passphrases."), 400
        if pin != confirm:
            return jsonify(error="PIN and confirmation PIN do not match."), 400

        ukey = _current_user_key()
        sid = _current_sid()
        profile = session.get("profile") or {}
        client_ip = str(request.headers.get("X-Real-IP") or request.remote_addr or "unknown")
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_pin_configs", {"byUser": {}})
            policy = _get_pin_policy(conn)
            auto_lock = max(5, min(240, int(body.get("autoLockMinutes") or policy.get("autoLockMinutes") or 30)))
            by_u = dict(doc.get("byUser") or {})
            existing = dict(by_u.get(ukey) or {})

            if existing.get("pinHash"):
                # ALWAYS verify existing 4-digit PIN before changing (even if browser tab is unlocked!)
                if not _PIN_RE.fullmatch(current_pin) or not hmac.compare_digest(
                    _hash_pin(current_pin, existing.get("salt") or ""),
                    str(existing.get("pinHash") or ""),
                ):
                    return jsonify(error="Enter your current 4-digit PIN before changing it."), 401
                if existing.get("mustChangePin") and pin == current_pin:
                    return jsonify(error="Choose a new private 4-digit PIN different from your temporary PIN."), 400
            else:
                act_req, _ = _needs_activation_code(conn, doc, policy, ukey, profile)
                if act_req:
                    now_ts = time.time()
                    exp_ts = float(existing.get("activationCodeExpiresAt") or 0)
                    stored_h = str(existing.get("activationCodeHash") or "")
                    stored_s = str(existing.get("activationCodeSalt") or "")
                    if not act_code:
                        _emit_pin_security_alert(
                            conn,
                            f"Blocked Self-PIN Setup Attempt: {ukey}",
                            f"Unenrolled account '{ukey}' attempted to create a 4-digit PIN without an Admin Activation Code from IP {client_ip}.",
                            level="critical",
                            event_slug=f"hijack-{ukey}",
                        )
                        return jsonify(
                            error="Admin 1-Time 6-Digit Activation Code is required to enroll your first PIN. Contact an Administrator.",
                            code="activation_code_required",
                            activationRequired=True,
                        ), 403
                    if not stored_h or exp_ts <= now_ts:
                        _emit_pin_security_alert(
                            conn,
                            f"Blocked PIN Setup (No/Expired Code): {ukey}",
                            f"Account '{ukey}' submitted an activation code from IP {client_ip}, but no active code was issued or it expired.",
                            level="critical",
                            event_slug=f"hijack-exp-{ukey}",
                        )
                        return jsonify(
                            error="No active Activation Code found (or code expired). Ask an Administrator to issue a fresh 6-digit code.",
                            code="invalid_activation_code",
                            activationRequired=True,
                        ), 403
                    if not _ACT_CODE_RE.fullmatch(act_code) or not hmac.compare_digest(_hash_pin(act_code, stored_s), stored_h):
                        tries = int(existing.get("activationCodeAttempts") or 0) + 1
                        existing["activationCodeAttempts"] = tries
                        if tries >= 5:
                            existing["activationCodeHash"] = ""
                            existing["activationCodeExpiresAt"] = 0
                        by_u[ukey] = existing
                        doc["byUser"] = by_u
                        _save_state_doc(conn, "infra_pin_configs", doc)
                        _emit_pin_security_alert(
                            conn,
                            f"Wrong PIN Activation Code Attempt ({tries}/5): {ukey}",
                            f"Invalid 6-digit PIN Activation Code submitted for '{ukey}' from IP {client_ip}."
                            + (" Code invalidated after 5 failed tries!" if tries >= 5 else ""),
                            level="critical",
                            event_slug=f"hijack-bad-{ukey}",
                        )
                        return jsonify(
                            error="Invalid 6-digit Activation Code." + (" Code burned after 5 failed tries." if tries >= 5 else ""),
                            code="invalid_activation_code",
                            activationRequired=True,
                        ), 403

            salt_b64 = base64.b64encode(os.urandom(16)).decode("ascii")
            by_u[ukey] = {
                "pinHash": _hash_pin(pin, salt_b64),
                "salt": salt_b64,
                "mustChangePin": False,
                "autoLockMinutes": auto_lock,
                "failedAttempts": 0,
                "lockedUntil": 0,
                "activationCodeHash": "",
                "activationCodeSalt": "",
                "activationCodeExpiresAt": 0,
                "updatedAt": _now_iso(),
            }
            doc["byUser"] = by_u
            _save_state_doc(conn, "infra_pin_configs", doc)
            _emit_pin_security_alert(
                conn,
                f"4-Digit PIN Enrolled / Updated: {ukey}",
                f"User '{ukey}' enrolled or updated their 4-digit App-Lock PIN from IP {client_ip}.",
                level="info",
                event_slug=f"enrolled-{ukey}",
            )
        with _INFRA_PIN_LOCK:
            _INFRA_PIN_SESSIONS[(sid, ukey)] = time.time() + auto_lock * 60
        return jsonify(ok=True, hasPin=True, configured=True, unlocked=True, mustChangePin=False, autoLockMinutes=auto_lock, lockedModules=policy.get("lockedModules") or [])

    @app.post("/api/infra/pin/unlock")
    @signed_in
    def infra_pin_unlock():
        body = request.get_json(silent=True) or {}
        pin = str(body.get("pin") or "").strip()
        if not _PIN_RE.fullmatch(pin):
            return jsonify(error="Enter a valid 4-digit numeric PIN."), 400
        ukey = _current_user_key()
        sid = _current_sid()
        client_ip = str(request.headers.get("X-Real-IP") or request.remote_addr or "unknown")
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_pin_configs", {"byUser": {}})
            policy = _get_pin_policy(conn)
            by_u = dict(doc.get("byUser") or {})
            u_cfg = dict(by_u.get(ukey) or {})
            if not u_cfg.get("pinHash"):
                return jsonify(error="Set up your 4-digit PIN first.", needsSetup=True), 400
            now_ts = time.time()
            locked_until = float(u_cfg.get("lockedUntil") or 0)
            if locked_until > now_ts:
                rem = int(locked_until - now_ts)
                return jsonify(error=f"Too many wrong PIN tries. Try again in {rem}s.", cooldownSeconds=rem), 429
            expected = str(u_cfg.get("pinHash") or "")
            actual = _hash_pin(pin, str(u_cfg.get("salt") or ""))
            if not hmac.compare_digest(actual, expected):
                fails = int(u_cfg.get("failedAttempts") or 0) + 1
                u_cfg["failedAttempts"] = fails
                if fails >= 5:
                    u_cfg["lockedUntil"] = now_ts + 300
                    u_cfg["failedAttempts"] = 0
                    _emit_pin_security_alert(
                        conn,
                        f"4-Digit PIN Brute-Force Lockout (5 min): {ukey}",
                        f"5 consecutive wrong 4-digit PIN attempts for '{ukey}' from IP {client_ip}. Account PIN locked for 5 minutes.",
                        level="critical",
                        event_slug=f"bruteforce-{ukey}",
                    )
                by_u[ukey] = u_cfg
                doc["byUser"] = by_u
                _save_state_doc(conn, "infra_pin_configs", doc)
                return jsonify(error="Incorrect 4-digit PIN.", failedAttempts=fails, remainingAttempts=max(0, 5 - fails)), 401
            u_cfg["failedAttempts"] = 0
            u_cfg["lockedUntil"] = 0
            by_u[ukey] = u_cfg
            doc["byUser"] = by_u
            _save_state_doc(conn, "infra_pin_configs", doc)
            auto_lock = int(policy.get("autoLockMinutes") or u_cfg.get("autoLockMinutes") or 30)
            if u_cfg.get("mustChangePin"):
                return jsonify(ok=True, unlocked=False, mustChangePin=True, message="Temporary PIN verified — create your private 4-digit PIN now.")
        with _INFRA_PIN_LOCK:
            _INFRA_PIN_SESSIONS[(sid, ukey)] = time.time() + auto_lock * 60
        return jsonify(ok=True, unlocked=True, mustChangePin=False, autoLockMinutes=auto_lock)

    @app.post("/api/infra/pin/lock")
    @signed_in
    def infra_pin_lock():
        ukey = _current_user_key()
        sid = _current_sid()
        with _INFRA_PIN_LOCK:
            _INFRA_PIN_SESSIONS.pop((sid, ukey), None)
        return jsonify(ok=True, unlocked=False)

    @app.post("/api/infra/pin/admin-reset")
    @admin_required
    def infra_pin_admin_reset():
        body = request.get_json(silent=True) or {}
        target = _ukey(body.get("username") or _current_user_key())
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "settings", write=True, force_always=True)
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_pin_configs", {"byUser": {}})
            by_u = dict(doc.get("byUser") or {})
            by_u.pop(target, None)
            doc["byUser"] = by_u
            _save_state_doc(conn, "infra_pin_configs", doc)
            _emit_pin_security_alert(
                conn,
                f"4-Digit PIN Reset by Admin: {target}",
                f"Admin {_current_user_key()} reset the 4-digit PIN for '{target}'. A fresh Activation Code will be required to re-enroll.",
                level="warn",
                event_slug=f"reset-{target}",
            )
        with _INFRA_PIN_LOCK:
            stale = [k for k in _INFRA_PIN_SESSIONS if k[1] == target]
            for k in stale:
                _INFRA_PIN_SESSIONS.pop(k, None)
        return jsonify(ok=True, resetUser=target)

    def check_global_module_pin(module_name, write=False):
        with db_fn() as conn:
            return _require_pin_unlocked(conn, module_name, write=write)

    # =========================================================================
    # 1. PXE BOOT & OS DEPLOYMENT SERVER
    # =========================================================================

    @app.get("/api/pxe/overview")
    @signed_in
    def pxe_overview():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "pxe")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
            assets = _get_state_doc(conn, "assets", [])
        host_ip = _detect_host_ip()
        cfg = doc.get("config") or {}
        if not cfg.get("serverIp"):
            cfg["serverIp"] = host_ip
        base_url = cfg.get("httpBaseUrl") or str(getattr(request, "host_url", f"http://{host_ip}:8848/")).rstrip("/")
        host_status = updater_ipc({"action": "pxe_status"}, timeout=5)
        images = doc.get("images") or []
        hosts = doc.get("hosts") or []
        return jsonify(
            ok=True,
            config=cfg,
            images=images,
            hosts=hosts,
            bootLogs=(doc.get("bootLogs") or [])[:50],
            menuPreview=_build_ipxe_script(doc, base_url),
            menuUrl=f"{base_url}/pxe/menu.ipxe",
            hostService=host_status,
            summary={
                "totalImages": len(images),
                "uploadedImages": sum(1 for i in images if i.get("uploaded") or i.get("filename")),
                "pinnedHosts": len(hosts),
                "bootEvents": len(doc.get("bootLogs") or []),
                "assetsWithMac": sum(1 for a in assets if _clean_mac(a.get("macAddress") or a.get("mac_address"))),
            },
        )

    @app.put("/api/pxe/config")
    @signed_in
    def pxe_save_config():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "pxe")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
            cfg = dict(doc.get("config") or {})
            cfg["enabled"] = bool(body.get("enabled", cfg.get("enabled", False)))
            cfg["mode"] = "full_dhcp" if str(body.get("mode") or "").lower() == "full_dhcp" else "proxydhcp"
            cfg["interface"] = re.sub(r"[^A-Za-z0-9._:-]", "", str(body.get("interface") or cfg.get("interface") or "eth0"))[:32] or "eth0"
            cfg["serverIp"] = str(body.get("serverIp") or cfg.get("serverIp") or _detect_host_ip()).strip()[:64]
            cfg["subnetRange"] = str(body.get("subnetRange") or cfg.get("subnetRange") or "").strip()[:64]
            cfg["dhcpStart"] = str(body.get("dhcpStart") or cfg.get("dhcpStart") or "").strip()[:45]
            cfg["dhcpEnd"] = str(body.get("dhcpEnd") or cfg.get("dhcpEnd") or "").strip()[:45]
            cfg["bootTimeoutSec"] = max(3, min(120, int(body.get("bootTimeoutSec") or cfg.get("bootTimeoutSec") or 20)))
            cfg["uefiEnabled"] = bool(body.get("uefiEnabled", True))
            cfg["biosEnabled"] = bool(body.get("biosEnabled", True))
            cfg["defaultImageId"] = str(body.get("defaultImageId") or "").strip()[:80]
            cfg["httpBaseUrl"] = str(body.get("httpBaseUrl") or "").strip()[:200]
            cfg["updatedAt"] = _now_iso()
            doc["config"] = cfg
            _save_state_doc(conn, "infra_pxe", doc)
        base_url = cfg.get("httpBaseUrl") or str(getattr(request, "host_url", "")).rstrip("/")
        host_res = updater_ipc({"action": "pxe_apply", "config": cfg, "menuIpxe": _build_ipxe_script(doc, base_url)}, timeout=45)
        return jsonify(ok=True, config=cfg, hostResult=host_res)

    @app.post("/api/pxe/images")
    @signed_in
    def pxe_upsert_image():
        body = request.get_json(silent=True) or {}
        name = str(body.get("name") or "").strip()[:120]
        if not name:
            return jsonify(error="Image display name is required."), 400
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "pxe")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
            images = list(doc.get("images") or [])
            img_id = str(body.get("id") or "").strip() or f"pxe-{uuid.uuid4().hex[:8]}"
            existing = next((x for x in images if x.get("id") == img_id), None)
            rec = dict(existing or {})
            rec.update({
                "id": img_id,
                "name": name,
                "osFamily": str(body.get("osFamily") or rec.get("osFamily") or "ubuntu").lower()[:24],
                "arch": str(body.get("arch") or rec.get("arch") or "x86_64")[:16],
                "filename": str(body.get("filename") if "filename" in body else rec.get("filename") or "").strip()[:180],
                "kernelPath": str(body.get("kernelPath") or rec.get("kernelPath") or "casper/vmlinuz").strip()[:160],
                "initrdPath": str(body.get("initrdPath") or rec.get("initrdPath") or "casper/initrd").strip()[:160],
                "bootArgs": str(body.get("bootArgs") or rec.get("bootArgs") or "").strip()[:400],
                "unattendedScript": str(body.get("unattendedScript") if "unattendedScript" in body else rec.get("unattendedScript") or "")[:32000],
                "enabled": bool(body.get("enabled", rec.get("enabled", True))),
                "bootOrder": int(body.get("bootOrder") or rec.get("bootOrder") or (len(images) + 1)),
                "updatedAt": _now_iso(),
            })
            rec.setdefault("fileSize", 0)
            rec.setdefault("sha256", "")
            rec.setdefault("uploaded", bool(rec.get("filename")))
            rec.setdefault("createdAt", _now_iso())
            if existing:
                images = [rec if x.get("id") == img_id else x for x in images]
            else:
                images.append(rec)
            doc["images"] = images
            _save_state_doc(conn, "infra_pxe", doc)
        return jsonify(ok=True, image=rec)

    @app.post("/api/pxe/images/upload")
    @signed_in
    def pxe_upload_image():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "pxe")
            if guard:
                return guard
        f = request.files.get("file")
        if not f or not f.filename:
            return jsonify(error="Select an ISO, WIM, IMG, or kernel boot file to upload."), 400
        safe_fn = secure_filename(f.filename) or f"image-{uuid.uuid4().hex[:6]}.iso"
        ext = Path(safe_fn).suffix.lower()
        if ext not in (".iso", ".wim", ".img", ".efi", ".ipxe", ".gz", ".xz", ".squashfs", ".bin", ".sdi"):
            return jsonify(error=f"Unsupported PXE boot file extension '{ext}'. Allowed: .iso, .wim, .img, .efi, .ipxe, .squashfs, .gz, .xz."), 400
        img_id = str(request.form.get("id") or "").strip() or f"pxe-{uuid.uuid4().hex[:8]}"
        name = str(request.form.get("name") or Path(safe_fn).stem).strip()[:120]
        os_family = str(request.form.get("osFamily") or ("windows" if "win" in safe_fn.lower() else "ubuntu")).lower()[:24]
        arch = str(request.form.get("arch") or "x86_64")[:16]

        target_dir = pxe_dir / img_id
        target_dir.mkdir(parents=True, exist_ok=True)
        dest = target_dir / safe_fn
        h = hashlib.sha256()
        total = 0
        with open(dest, "wb") as out:
            while True:
                chunk = f.stream.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                h.update(chunk)
                total += len(chunk)
        sha_hex = h.hexdigest()

        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
            images = list(doc.get("images") or [])
            existing = next((x for x in images if x.get("id") == img_id), None)
            rec = dict(existing or {})
            rec.update({
                "id": img_id,
                "name": name,
                "osFamily": os_family,
                "arch": arch,
                "filename": safe_fn,
                "fileSize": total,
                "sha256": sha_hex,
                "kernelPath": rec.get("kernelPath") or ("wimboot" if os_family == "windows" else "casper/vmlinuz"),
                "initrdPath": rec.get("initrdPath") or ("sources/boot.wim" if os_family == "windows" else "casper/initrd"),
                "bootArgs": rec.get("bootArgs") or ("gui" if os_family == "windows" else "ip=dhcp autoinstall"),
                "enabled": True,
                "uploaded": True,
                "bootOrder": int(rec.get("bootOrder") or (len(images) + 1)),
                "updatedAt": _now_iso(),
            })
            rec.setdefault("createdAt", _now_iso())
            if existing:
                images = [rec if x.get("id") == img_id else x for x in images]
            else:
                images.append(rec)
            doc["images"] = images
            _save_state_doc(conn, "infra_pxe", doc)
        return jsonify(ok=True, image=rec), 201

    @app.delete("/api/pxe/images/<img_id>")
    @signed_in
    def pxe_delete_image(img_id):
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "pxe")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
            doc["images"] = [x for x in (doc.get("images") or []) if x.get("id") != img_id]
            _save_state_doc(conn, "infra_pxe", doc)
        safe_id = re.sub(r"[^A-Za-z0-9_-]", "", img_id)
        if safe_id:
            shutil.rmtree(pxe_dir / safe_id, ignore_errors=True)
        return jsonify(ok=True)

    @app.post("/api/pxe/hosts")
    @signed_in
    def pxe_upsert_host():
        body = request.get_json(silent=True) or {}
        mac = _clean_mac(body.get("mac"))
        if not mac:
            return jsonify(error="Valid MAC address (AA:BB:CC:DD:EE:FF) is required."), 400
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "pxe")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
            hosts = list(doc.get("hosts") or [])
            hid = str(body.get("id") or "").strip() or f"pxeh-{uuid.uuid4().hex[:7]}"
            rec = {
                "id": hid,
                "mac": mac,
                "assetTag": str(body.get("assetTag") or "").strip()[:64],
                "hostname": str(body.get("hostname") or mac).strip()[:80],
                "imageId": str(body.get("imageId") or "").strip()[:80],
                "oneTime": bool(body.get("oneTime", True)),
                "enabled": bool(body.get("enabled", True)),
                "updatedAt": _now_iso(),
            }
            hosts = [x for x in hosts if x.get("id") != hid and _clean_mac(x.get("mac")) != mac]
            hosts.append(rec)
            doc["hosts"] = hosts
            _save_state_doc(conn, "infra_pxe", doc)
        return jsonify(ok=True, host=rec)

    @app.delete("/api/pxe/hosts/<host_id>")
    @signed_in
    def pxe_delete_host(host_id):
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "pxe")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
            doc["hosts"] = [x for x in (doc.get("hosts") or []) if x.get("id") != host_id]
            _save_state_doc(conn, "infra_pxe", doc)
        return jsonify(ok=True)

    @app.get("/pxe/menu.ipxe")
    def pxe_serve_menu():
        mac = _clean_mac(request.args.get("mac") or "")
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
            logs = list(doc.get("bootLogs") or [])
            logs.insert(0, {"at": _now_iso(), "clientIp": request.remote_addr or "", "mac": mac or "broadcast", "event": "menu.ipxe requested"})
            doc["bootLogs"] = logs[:120]
            _save_state_doc(conn, "infra_pxe", doc)
        base_url = str(getattr(request, "host_url", "http://127.0.0.1:8848/")).rstrip("/")
        return Response(_build_ipxe_script(doc, base_url, mac_filter=mac), mimetype="text/plain; charset=utf-8")

    @app.get("/pxe/host/<mac>.ipxe")
    def pxe_serve_host_menu(mac):
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
            mc = _clean_mac(mac)
            logs = list(doc.get("bootLogs") or [])
            logs.insert(0, {"at": _now_iso(), "clientIp": request.remote_addr or "", "mac": mc or mac, "event": "host.ipxe boot"})
            doc["bootLogs"] = logs[:120]
            for h in doc.get("hosts") or []:
                if _clean_mac(h.get("mac")) == mc and h.get("oneTime"):
                    h["lastBootedAt"] = _now_iso()
            _save_state_doc(conn, "infra_pxe", doc)
        base_url = str(getattr(request, "host_url", "http://127.0.0.1:8848/")).rstrip("/")
        return Response(_build_ipxe_script(doc, base_url, mac_filter=mac), mimetype="text/plain; charset=utf-8")

    @app.get("/pxe/autoinstall/<img_id>")
    @app.get("/pxe/autoinstall/<img_id>/user-data")
    def pxe_serve_autoinstall(img_id):
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
        img = next((x for x in (doc.get("images") or []) if x.get("id") == img_id), None)
        if not img:
            abort(404)
        return Response(str(img.get("unattendedScript") or "#cloud-config\n"), mimetype="text/plain; charset=utf-8")

    @app.get("/pxe/boot/<img_id>/<path:filename>")
    def pxe_serve_boot_file(img_id, filename):
        safe_id = re.sub(r"[^A-Za-z0-9_-]", "", img_id)
        if not safe_id:
            abort(404)
        base_dir = (pxe_dir / safe_id).resolve()
        target = (base_dir / filename).resolve()
        if not str(target).startswith(str(base_dir)) or not target.is_file():
            abort(404)
        return send_from_directory(target.parent, target.name)

    # =========================================================================
    # 2. REMOTE DESK (OFFICIAL RUSTDESK OSS LAN + LICENSE-SAFE BROWSER VIEWER)
    # =========================================================================

    @app.get("/remote-desk")
    @signed_in
    def serve_remote_desk_page():
        fp = app_dir / "remote_desk.html"
        if not fp.is_file():
            return "remote_desk.html not found", 404
        return send_from_directory(fp.parent, fp.name)

    @app.get("/api/remotedesk/overview")
    @signed_in
    def remotedesk_overview():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "remotedesk")
            if guard:
                return guard
            ex_rd = conn.execute("SELECT value FROM app_state WHERE key='infra_remotedesk'").fetchone()
            doc = _get_state_doc(conn, "infra_remotedesk", _default_remotedesk_doc())
            if not ex_rd:
                _save_state_doc(conn, "infra_remotedesk", doc)
            assets = _get_state_doc(conn, "assets", [])
            users = _get_state_doc(conn, "manual_users", [])
        cfg = dict(doc.get("config") or {})
        host_ip = _detect_host_ip()
        if not cfg.get("rustdeskHost"):
            cfg["rustdeskHost"] = host_ip
        if not cfg.get("guacamoleUrl"):
            cfg["guacamoleUrl"] = f"http://{host_ip}:8085/guacamole"
        host_status = updater_ipc({"action": "remotedesk_manage", "op": "status"}, timeout=6)
        if host_status.get("publicKey") and not cfg.get("publicKey"):
            cfg["publicKey"] = host_status["publicKey"]

        # Merge explicitly registered peers + assets that already have remoteId / IP
        peers_by_key = {}
        for p in doc.get("peers") or []:
            p_safe = {k: v for k, v in p.items() if k != "passwordEnc"}
            p_safe["hasPassword"] = bool(p.get("passwordEnc"))
            peers_by_key[str(p.get("id"))] = p_safe

        # Auto-enrich with asset status/owner
        asset_by_tag = {str(a.get("tag") or "").lower(): a for a in assets if isinstance(a, dict)}
        asset_by_ip = {str(a.get("ipAddress") or a.get("ip") or "").strip(): a for a in assets if isinstance(a, dict) and (a.get("ipAddress") or a.get("ip"))}
        for p in peers_by_key.values():
            a = asset_by_tag.get(str(p.get("assetTag") or "").lower()) or asset_by_ip.get(str(p.get("ip") or "").strip())
            if a:
                p.setdefault("assetTag", a.get("tag") or "")
                p.setdefault("assetName", a.get("name") or "")
                p["onlineStatus"] = a.get("ipStatus") or a.get("status") or p.get("onlineStatus") or "Unknown"
                if not p.get("username") and a.get("owner") and a.get("owner") != "Unassigned":
                    p["username"] = a.get("owner")

        # Also list assets that have remoteId directly on asset record
        linked_tags = {str(p.get("assetTag") or "").lower() for p in peers_by_key.values() if p.get("assetTag")}
        for a in assets:
            if not isinstance(a, dict):
                continue
            tag = str(a.get("tag") or "")
            rid = str(a.get("remoteId") or "").strip()
            if rid and tag.lower() not in linked_tags:
                peers_by_key[f"asset-{tag}"] = {
                    "id": f"asset-{tag}",
                    "hostname": a.get("name") or tag,
                    "assetTag": tag,
                    "assetName": a.get("name") or tag,
                    "username": a.get("owner") or "",
                    "dept": a.get("dept") or "",
                    "site": a.get("site") or "",
                    "ip": a.get("ipAddress") or "",
                    "os": a.get("osType") or a.get("type") or "",
                    "rustdeskId": rid,
                    "protocol": "rustdesk",
                    "hasPassword": bool(a.get("remotePassword")),
                    "onlineStatus": a.get("ipStatus") or a.get("status") or "Unknown",
                    "source": "asset_inventory",
                }

        peers_list = list(peers_by_key.values())
        return jsonify(
            ok=True,
            config=cfg,
            peers=peers_list,
            sessions=(doc.get("sessions") or [])[:50],
            hostService=host_status,
            summary={
                "totalPeers": len(peers_list),
                "onlinePeers": sum(1 for p in peers_list if str(p.get("onlineStatus") or "").lower() == "online"),
                "rustdeskLinked": sum(1 for p in peers_list if p.get("rustdeskId")),
                "browserReady": sum(1 for p in peers_list if p.get("ip")),
                "recentSessions": len(doc.get("sessions") or []),
                "totalUsers": len(users),
            },
        )

    @app.put("/api/remotedesk/config")
    @signed_in
    def remotedesk_save_config():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "remotedesk")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_remotedesk", _default_remotedesk_doc())
            cfg = dict(doc.get("config") or {})
            for field, maxlen in (
                ("engineMode", 24),
                ("rustdeskHost", 120),
                ("publicKey", 200),
                ("rustdeskWebUrl", 300),
                ("guacamoleUrl", 300),
                ("defaultProtocol", 24),
            ):
                if field in body:
                    cfg[field] = str(body.get(field) or "").strip()[:maxlen]
            if "idPort" in body:
                cfg["idPort"] = max(1, min(65535, int(body.get("idPort") or 21116)))
            if "relayPort" in body:
                cfg["relayPort"] = max(1, min(65535, int(body.get("relayPort") or 21117)))
            if "lanOnly" in body:
                cfg["lanOnly"] = bool(body.get("lanOnly"))
            if "requireApproval" in body:
                cfg["requireApproval"] = bool(body.get("requireApproval"))
            if body.get("rotateToken"):
                cfg["autoRegisterToken"] = secrets.token_urlsafe(24)
            cfg["updatedAt"] = _now_iso()
            doc["config"] = cfg
            _save_state_doc(conn, "infra_remotedesk", doc)
        return jsonify(ok=True, config=cfg)

    @app.post("/api/remotedesk/host-action")
    @admin_required
    def remotedesk_host_action():
        body = request.get_json(silent=True) or {}
        op = str(body.get("op") or "status").lower()
        if op not in ("status", "start", "stop", "restart", "read_key"):
            return jsonify(error="Unsupported Remote Desk host action."), 400
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "remotedesk")
            if guard:
                return guard
        res = updater_ipc({"action": "remotedesk_manage", "op": op}, timeout=90)
        if res.get("publicKey"):
            with db_fn() as conn:
                doc = _get_state_doc(conn, "infra_remotedesk", _default_remotedesk_doc())
                doc["config"]["publicKey"] = str(res["publicKey"]).strip()[:200]
                _save_state_doc(conn, "infra_remotedesk", doc)
        return jsonify(
            ok=bool(res.get("ok", False)),
            error="" if res.get("ok") else str(res.get("error") or "Host Bridge offline — run sudo bash setup-host-bridge.sh on Ubuntu server."),
            message=str(res.get("message") or ""),
            result=res,
        )

    @app.post("/api/remotedesk/peers")
    @signed_in
    def remotedesk_upsert_peer():
        body = request.get_json(silent=True) or {}
        hostname = str(body.get("hostname") or body.get("assetName") or "").strip()[:120]
        if not hostname and not body.get("rustdeskId") and not body.get("ip"):
            return jsonify(error="Provide Hostname, IP address, or RustDesk ID."), 400
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "remotedesk")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_remotedesk", _default_remotedesk_doc())
            peers = list(doc.get("peers") or [])
            pid = str(body.get("id") or "").strip() or f"rd-{uuid.uuid4().hex[:8]}"
            existing = next((x for x in peers if x.get("id") == pid), None)
            rec = dict(existing or {})
            pwd_plain = str(body.get("password") or "").strip()
            rec.update({
                "id": pid,
                "hostname": hostname or str(body.get("ip") or body.get("rustdeskId")),
                "assetTag": str(body.get("assetTag") or rec.get("assetTag") or "").strip()[:64],
                "username": str(body.get("username") or rec.get("username") or "").strip()[:80],
                "dept": str(body.get("dept") or rec.get("dept") or "").strip()[:80],
                "site": str(body.get("site") or rec.get("site") or "").strip()[:40],
                "ip": str(body.get("ip") or rec.get("ip") or "").strip()[:64],
                "os": str(body.get("os") or rec.get("os") or "Windows").strip()[:40],
                "rustdeskId": re.sub(r"\s+", "", str(body.get("rustdeskId") or rec.get("rustdeskId") or ""))[:40],
                "protocol": str(body.get("protocol") or rec.get("protocol") or "rdp").lower()[:16],
                "rdpPort": int(body.get("rdpPort") or rec.get("rdpPort") or 3389),
                "vncPort": int(body.get("vncPort") or rec.get("vncPort") or 5900),
                "rdpUser": str(body.get("rdpUser") or rec.get("rdpUser") or "").strip()[:80],
                "updatedAt": _now_iso(),
            })
            if pwd_plain:
                rec["passwordEnc"] = _enc_secret(app_secret, "remotedesk-peer", pwd_plain)
            if existing:
                peers = [rec if x.get("id") == pid else x for x in peers]
            else:
                peers.append(rec)
            doc["peers"] = peers
            _save_state_doc(conn, "infra_remotedesk", doc)

            # Auto-feed RustDesk ID back onto matching Asset Inventory record
            if rec.get("assetTag") or rec.get("ip"):
                assets = _get_state_doc(conn, "assets", [])
                changed = False
                for a in assets:
                    if not isinstance(a, dict):
                        continue
                    if (rec.get("assetTag") and str(a.get("tag") or "").lower() == rec["assetTag"].lower()) or (
                        rec.get("ip") and str(a.get("ipAddress") or "").strip() == rec["ip"]
                    ):
                        if rec.get("rustdeskId"):
                            a["remoteApp"] = "RustDesk"
                            a["remoteId"] = rec["rustdeskId"]
                            changed = True
                        break
                if changed:
                    _save_state_doc(conn, "assets", assets)
        out = {k: v for k, v in rec.items() if k != "passwordEnc"}
        out["hasPassword"] = bool(rec.get("passwordEnc"))
        return jsonify(ok=True, peer=out)

    @app.delete("/api/remotedesk/peers/<peer_id>")
    @signed_in
    def remotedesk_delete_peer(peer_id):
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "remotedesk")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_remotedesk", _default_remotedesk_doc())
            doc["peers"] = [x for x in (doc.get("peers") or []) if x.get("id") != peer_id]
            _save_state_doc(conn, "infra_remotedesk", doc)
        return jsonify(ok=True)

    @app.post("/api/remotedesk/register")
    def remotedesk_auto_register():
        """Token-authenticated endpoint called automatically by LAN Windows/Ubuntu installer scripts to auto-feed RustDesk ID & password."""
        body = request.get_json(silent=True) or {}
        tok = str(body.get("token") or request.headers.get("X-Northstar-RD-Token") or "").strip()
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_remotedesk", _default_remotedesk_doc())
            expected_tok = str((doc.get("config") or {}).get("autoRegisterToken") or "")
            if not expected_tok or not hmac.compare_digest(tok, expected_tok):
                return jsonify(error="Invalid Remote Desk registration token."), 401
            hostname = str(body.get("hostname") or "").strip()[:120]
            ip = str(body.get("ip") or request.remote_addr or "").strip()[:64]
            mac = _clean_mac(body.get("mac") or "")
            rd_id = re.sub(r"\s+", "", str(body.get("rustdeskId") or ""))[:40]
            pwd_plain = str(body.get("password") or "").strip()
            os_name = str(body.get("os") or "Windows").strip()[:60]
            username = str(body.get("username") or "").strip()[:80]

            assets = _get_state_doc(conn, "assets", [])
            matched_asset = None
            for a in assets:
                if not isinstance(a, dict):
                    continue
                if (mac and _clean_mac(a.get("macAddress") or a.get("mac_address")) == mac) or (
                    ip and str(a.get("ipAddress") or "").strip() == ip
                ) or (hostname and str(a.get("name") or "").strip().lower() == hostname.lower()):
                    matched_asset = a
                    if rd_id:
                        a["remoteApp"] = "RustDesk"
                        a["remoteId"] = rd_id
                    break
            if matched_asset:
                _save_state_doc(conn, "assets", assets)

            peers = list(doc.get("peers") or [])
            existing = next(
                (x for x in peers if (rd_id and x.get("rustdeskId") == rd_id) or (mac and _clean_mac(x.get("mac")) == mac) or (hostname and str(x.get("hostname") or "").lower() == hostname.lower())),
                None,
            )
            pid = (existing or {}).get("id") or f"rd-{uuid.uuid4().hex[:8]}"
            rec = dict(existing or {})
            rec.update({
                "id": pid,
                "hostname": hostname or (matched_asset.get("name") if matched_asset else ip),
                "assetTag": (matched_asset.get("tag") if matched_asset else rec.get("assetTag") or ""),
                "username": username or (matched_asset.get("owner") if matched_asset else rec.get("username") or ""),
                "dept": (matched_asset.get("dept") if matched_asset else rec.get("dept") or ""),
                "site": (matched_asset.get("site") if matched_asset else rec.get("site") or ""),
                "ip": ip,
                "mac": mac,
                "os": os_name,
                "rustdeskId": rd_id,
                "protocol": str(body.get("protocol") or ("vnc" if "linux" in os_name.lower() or "ubuntu" in os_name.lower() else "rdp")),
                "rdpPort": int(body.get("rdpPort") or 3389),
                "vncPort": int(body.get("vncPort") or 5900),
                "onlineStatus": "Online",
                "lastSeenAt": _now_iso(),
                "updatedAt": _now_iso(),
            })
            if pwd_plain:
                rec["passwordEnc"] = _enc_secret(app_secret, "remotedesk-peer", pwd_plain)
            if existing:
                peers = [rec if x.get("id") == pid else x for x in peers]
            else:
                peers.append(rec)
            doc["peers"] = peers
            _save_state_doc(conn, "infra_remotedesk", doc)
        return jsonify(ok=True, peerId=pid, matchedAssetTag=rec.get("assetTag") or "", rustdeskId=rd_id)

    @app.post("/api/remotedesk/launch")
    @signed_in
    def remotedesk_launch():
        body = request.get_json(silent=True) or {}
        asset_tag = str(body.get("assetTag") or "").strip()
        peer_id = str(body.get("peerId") or "").strip()
        username = str(body.get("username") or "").strip()
        ip_in = str(body.get("ip") or "").strip()
        mode = str(body.get("mode") or "auto").lower()

        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "remotedesk")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_remotedesk", _default_remotedesk_doc())
            assets = _get_state_doc(conn, "assets", [])
            cfg = doc.get("config") or {}
            peers = doc.get("peers") or []

            peer = next((x for x in peers if peer_id and x.get("id") == peer_id), None)
            if not peer and asset_tag:
                peer = next((x for x in peers if str(x.get("assetTag") or "").lower() == asset_tag.lower()), None)
            if not peer and username:
                peer = next((x for x in peers if str(x.get("username") or "").lower() == username.lower()), None)
            if not peer and ip_in:
                peer = next((x for x in peers if str(x.get("ip") or "") == ip_in), None)

            asset = None
            if asset_tag:
                asset = next((a for a in assets if isinstance(a, dict) and str(a.get("tag") or "").lower() == asset_tag.lower()), None)
            if not asset and username:
                asset = next((a for a in assets if isinstance(a, dict) and str(a.get("owner") or "").lower() == username.lower()), None)
            if not asset and ip_in:
                asset = next((a for a in assets if isinstance(a, dict) and str(a.get("ipAddress") or "") == ip_in), None)

            target_host = (peer or {}).get("ip") or (asset or {}).get("ipAddress") or ip_in
            target_name = (peer or {}).get("hostname") or (asset or {}).get("name") or asset_tag or username or target_host
            rd_id = (peer or {}).get("rustdeskId") or (asset or {}).get("remoteId") or ""
            pwd_plain = _dec_secret(app_secret, "remotedesk-peer", (peer or {}).get("passwordEnc") or "") or str((asset or {}).get("remotePassword") or "")
            os_type = (peer or {}).get("os") or (asset or {}).get("osType") or (asset or {}).get("type") or "Windows"
            proto = (peer or {}).get("protocol") or ("vnc" if any(k in os_type.lower() for k in ("linux", "ubuntu", "debian")) else "rdp")
            port = int((peer or {}).get("vncPort") or 5900) if proto == "vnc" else int((peer or {}).get("rdpPort") or 3389)

            host_ip = _detect_host_ip()
            guac_base = (cfg.get("guacamoleUrl") or f"http://{host_ip}:8085/guacamole").rstrip("/")
            rd_web = str(cfg.get("rustdeskWebUrl") or "").strip().rstrip("/")
            rustdesk_uri = f"rustdesk://connection/new/{urllib.parse.quote(rd_id)}" if rd_id else ""
            rd_web_url = f"{rd_web}/#/connection/new/{urllib.parse.quote(rd_id)}" if (rd_web and rd_id) else ""

            actor = (session.get("profile") or {}).get("name") or _current_user_key()
            sess_rec = {
                "id": "rds-" + uuid.uuid4().hex[:8],
                "actor": actor,
                "targetName": target_name,
                "assetTag": (peer or {}).get("assetTag") or (asset or {}).get("tag") or asset_tag,
                "targetIp": target_host,
                "rustdeskId": rd_id,
                "mode": mode,
                "protocol": proto,
                "startedAt": _now_iso(),
            }
            sessions = list(doc.get("sessions") or [])
            sessions.insert(0, sess_rec)
            doc["sessions"] = sessions[:150]
            _save_state_doc(conn, "infra_remotedesk", doc)

        return jsonify(
            ok=True,
            session=sess_rec,
            target={
                "name": target_name,
                "assetTag": sess_rec["assetTag"],
                "ip": target_host,
                "os": os_type,
                "protocol": proto,
                "port": port,
                "rdpUser": (peer or {}).get("rdpUser") or (peer or {}).get("username") or "",
                "rustdeskId": rd_id,
                "password": pwd_plain,
                "rustdeskUri": rustdesk_uri,
                "rustdeskWebUrl": rd_web_url,
                "guacamoleUrl": guac_base,
                "rustdeskServerHost": cfg.get("rustdeskHost") or host_ip,
                "rustdeskPublicKey": cfg.get("publicKey") or "",
            },
        )

    @app.get("/api/remotedesk/installer/<platform>")
    @signed_in
    def remotedesk_download_installer(platform):
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "remotedesk")
            if guard:
                return guard
            ex_rd = conn.execute("SELECT value FROM app_state WHERE key='infra_remotedesk'").fetchone()
            doc = _get_state_doc(conn, "infra_remotedesk", _default_remotedesk_doc())
            if not ex_rd:
                _save_state_doc(conn, "infra_remotedesk", doc)
        cfg = doc.get("config") or {}
        host_ip = cfg.get("rustdeskHost") or _detect_host_ip()
        pub_key = cfg.get("publicKey") or "<RUN_HOST_START_TO_GENERATE_KEY>"
        token = cfg.get("autoRegisterToken") or ""
        reg_url = str(getattr(request, "host_url", f"http://{host_ip}:8848/")).rstrip("/") + "/api/remotedesk/register"

        if platform.lower() == "windows":
            ps1 = f"""# Northstar LAN-Only RustDesk OSS + Browser Remote Auto-Setup (Windows PowerShell - Run as Admin)
$ErrorActionPreference = 'Stop'
$ServerIp = '{host_ip}'
$PubKey = '{pub_key}'
$RegUrl = '{reg_url}'
$Token = '{token}'
$PermPass = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 12 | ForEach-Object {{[char]$_}})

Write-Host '==> Configuring RustDesk OSS for LAN Server:' $ServerIp
$rdExe = 'C:\\Program Files\\RustDesk\\rustdesk.exe'
if (!(Test-Path $rdExe)) {{
  Write-Host 'Install official RustDesk MSI/EXE from https://github.com/rustdesk/rustdesk/releases first, then re-run.' -ForegroundColor Yellow
}} else {{
  & $rdExe --password $PermPass
  $cfgDir = "$env:AppData\\RustDesk\\config"
  New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null
  @"
rendezvous_server = '$ServerIp`:{cfg.get('idPort',21116)}'
nat_type = 1
serial = 0
[options]
custom-rendezvous-server = '$ServerIp'
relay-server = '$ServerIp'
key = '$PubKey'
direct-server = 'Y'
allow-remote-config-modification = 'N'
"@ | Set-Content "$cfgDir\\RustDesk2.toml" -Encoding UTF8
  $rdId = (& $rdExe --get-id).Trim()
}}
# Enable Windows RDP on LAN for 1-click Browser Remote Desk (Apache Guacamole)
Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 0 -ErrorAction SilentlyContinue
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue

$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {{$_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.*'}} | Select-Object -First 1).IPAddress
$mac = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).MacAddress
$payload = @{{
  token = $Token; hostname = $env:COMPUTERNAME; ip = $ip; mac = $mac;
  os = 'Windows'; username = $env:USERNAME; rustdeskId = $rdId; password = $PermPass; protocol = 'rdp'
}} | ConvertTo-Json
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {{$true}}
Invoke-RestMethod -Uri $RegUrl -Method Post -Headers @{{'X-Requested-With'='NorthstarIT'}} -ContentType 'application/json' -Body $payload | Out-Null
Write-Host 'SUCCESS: Registered with Northstar IT Remote Desk!' -ForegroundColor Green
"""
            return Response(ps1, mimetype="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=northstar-remotedesk-windows.ps1"})

        sh = f"""#!/usr/bin/env bash
# Northstar LAN-Only RustDesk OSS + Browser VNC Auto-Setup (Ubuntu / Debian)
set -euo pipefail
SERVER_IP="{host_ip}"
PUB_KEY="{pub_key}"
REG_URL="{reg_url}"
TOKEN="{token}"
PERM_PASS="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 12 || echo 'NsLan2026!')"
RD_ID=""
if command -v rustdesk >/dev/null 2>&1; then
  rustdesk --password "$PERM_PASS" || true
  RD_ID="$(rustdesk --get-id 2>/dev/null || true)"
  mkdir -p /root/.config/rustdesk
  cat >/root/.config/rustdesk/RustDesk2.toml <<EOF
rendezvous_server = '$SERVER_IP:{cfg.get('idPort',21116)}'
[options]
custom-rendezvous-server = '$SERVER_IP'
relay-server = '$SERVER_IP'
key = '$PUB_KEY'
direct-server = 'Y'
EOF
fi
IP_ADDR="$(hostname -I | awk '{{print $1}}')"
MAC_ADDR="$(ip link show | awk '/ether/ {{print $2; exit}}')"
curl -sk -X POST "$REG_URL" -H "X-Requested-With: NorthstarIT" -H "Content-Type: application/json" -d "{{\\"token\\":\\"$TOKEN\\",\\"hostname\\":\\"$(hostname)\\",\\"ip\\":\\"$IP_ADDR\\",\\"mac\\":\\"$MAC_ADDR\\",\\"os\\":\\"Ubuntu Linux\\",\\"rustdeskId\\":\\"$RD_ID\\",\\"password\\":\\"$PERM_PASS\\",\\"protocol\\":\\"vnc\\"}}"
echo "Done: registered $(hostname) ($IP_ADDR) with Northstar Remote Desk."
"""
        return Response(sh, mimetype="text/x-shellscript; charset=utf-8", headers={"Content-Disposition": "attachment; filename=northstar-remotedesk-ubuntu.sh"})

    # =========================================================================
    # 3. ENDPOINT SECURITY — OFFICIAL WAZUH INTEGRATION
    # =========================================================================

    @app.get("/api/endpoint/overview")
    @signed_in
    def endpoint_overview():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "endpoint")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_wazuh", _default_wazuh_doc())
            assets = _get_state_doc(conn, "assets", [])
        cfg = {k: v for k, v in (doc.get("config") or {}).items() if k != "apiPasswordEnc"}
        cfg["hasApiPassword"] = bool((doc.get("config") or {}).get("apiPasswordEnc"))
        host_ip = _detect_host_ip()
        if not cfg.get("dashboardUrl"):
            cfg["dashboardUrl"] = f"https://{host_ip}:8443"
        if not cfg.get("managerHost"):
            cfg["managerHost"] = host_ip
        host_status = updater_ipc({"action": "wazuh_manage", "op": "status"}, timeout=6)

        agents = list(doc.get("agents") or [])
        asset_by_ip = {str(a.get("ipAddress") or "").strip(): a for a in assets if isinstance(a, dict) and a.get("ipAddress")}
        asset_by_name = {str(a.get("name") or "").strip().lower(): a for a in assets if isinstance(a, dict) and a.get("name")}
        enriched = []
        for ag in agents:
            row = dict(ag)
            a = asset_by_ip.get(str(ag.get("ip") or "").strip()) or asset_by_name.get(str(ag.get("name") or "").strip().lower())
            if a:
                row["assetTag"] = a.get("tag") or ""
                row["assetOwner"] = a.get("owner") or "Unassigned"
                row["assetDept"] = a.get("dept") or ""
                row["assetSite"] = a.get("site") or ""
            enriched.append(row)

        return jsonify(
            ok=True,
            config=cfg,
            agents=enriched,
            alerts=(doc.get("alerts") or [])[:60],
            policies=doc.get("policies") or [],
            actionLogs=(doc.get("actionLogs") or [])[:50],
            hostService=host_status,
            summary={
                "totalAgents": len(enriched),
                "activeAgents": sum(1 for x in enriched if str(x.get("status") or "").lower() == "active"),
                "disconnectedAgents": sum(1 for x in enriched if str(x.get("status") or "").lower() == "disconnected"),
                "criticalAlerts": sum(1 for x in (doc.get("alerts") or []) if int(x.get("level") or 0) >= 10),
                "mappedToAssets": sum(1 for x in enriched if x.get("assetTag")),
            },
        )

    @app.put("/api/endpoint/config")
    @signed_in
    def endpoint_save_config():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "endpoint")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_wazuh", _default_wazuh_doc())
            cfg = dict(doc.get("config") or {})
            for field, maxlen in (("managerHost", 120), ("apiUrl", 240), ("dashboardUrl", 240), ("apiUser", 80), ("clusterRole", 24)):
                if field in body:
                    cfg[field] = str(body.get(field) or "").strip()[:maxlen]
            if "enabled" in body:
                cfg["enabled"] = bool(body.get("enabled"))
            if "verifyTls" in body:
                cfg["verifyTls"] = bool(body.get("verifyTls"))
            if body.get("apiPassword"):
                cfg["apiPasswordEnc"] = _enc_secret(app_secret, "wazuh-api", str(body.get("apiPassword")))
            doc["config"] = cfg
            _save_state_doc(conn, "infra_wazuh", doc)
        safe_cfg = {k: v for k, v in cfg.items() if k != "apiPasswordEnc"}
        safe_cfg["hasApiPassword"] = bool(cfg.get("apiPasswordEnc"))
        return jsonify(ok=True, config=safe_cfg)

    @app.post("/api/endpoint/sync")
    @signed_in
    def endpoint_sync_agents():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "endpoint")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_wazuh", _default_wazuh_doc())
            cfg = dict(doc.get("config") or {})
        ok_api, res = _wazuh_api_call(cfg, app_secret, "GET", "/agents?limit=500")
        if not ok_api:
            with db_fn() as conn:
                doc = _get_state_doc(conn, "infra_wazuh", _default_wazuh_doc())
                doc["config"]["lastSyncAt"] = _now_iso()
                doc["config"]["lastSyncStatus"] = str(res.get("error") or "Connection failed")[:220]
                _save_state_doc(conn, "infra_wazuh", doc)
            return jsonify(ok=False, error=res.get("error") or "Could not reach Wazuh Manager API."), 502

        items = ((res.get("data") or {}).get("affected_items") or [])
        agents = []
        for it in items:
            if not isinstance(it, dict):
                continue
            os_obj = it.get("os") if isinstance(it.get("os"), dict) else {}
            agents.append({
                "id": str(it.get("id") or ""),
                "name": str(it.get("name") or ""),
                "ip": str(it.get("ip") or ""),
                "status": str(it.get("status") or "unknown"),
                "osName": f"{os_obj.get('name', '')} {os_obj.get('version', '')}".strip(),
                "version": str(it.get("version") or ""),
                "lastKeepAlive": str(it.get("lastKeepAlive") or ""),
                "group": ", ".join(it.get("group") or []) if isinstance(it.get("group"), list) else str(it.get("group") or ""),
            })
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_wazuh", _default_wazuh_doc())
            doc["agents"] = agents
            doc["config"]["lastSyncAt"] = _now_iso()
            doc["config"]["lastSyncStatus"] = f"Synced {len(agents)} agents"
            _save_state_doc(conn, "infra_wazuh", doc)
        return jsonify(ok=True, count=len(agents), agents=agents)

    @app.post("/api/endpoint/agents/<agent_id>/action")
    @signed_in
    def endpoint_agent_action(agent_id):
        body = request.get_json(silent=True) or {}
        action = str(body.get("action") or "").strip().lower()
        allowed = {"restart", "syscheck", "usb-block", "usb-allow", "firewall-drop"}
        if action not in allowed:
            return jsonify(error=f"Unsupported endpoint action '{action}'."), 400
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "endpoint")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_wazuh", _default_wazuh_doc())
            cfg = dict(doc.get("config") or {})

        api_ok, api_res = False, {}
        if action == "restart":
            api_ok, api_res = _wazuh_api_call(cfg, app_secret, "PUT", f"/agents/{urllib.parse.quote(agent_id)}/restart")
        elif action == "syscheck":
            api_ok, api_res = _wazuh_api_call(cfg, app_secret, "PUT", f"/syscheck?agents_list={urllib.parse.quote(agent_id)}")
        else:
            cmd_map = {
                "usb-block": "northstar-usb-block",
                "usb-allow": "northstar-usb-allow",
                "firewall-drop": "firewall-drop",
            }
            api_ok, api_res = _wazuh_api_call(
                cfg,
                app_secret,
                "PUT",
                f"/active-response?agents_list={urllib.parse.quote(agent_id)}",
                body={"command": cmd_map[action], "arguments": body.get("arguments") or []},
            )

        actor = (session.get("profile") or {}).get("name") or _current_user_key()
        log_entry = {
            "at": _now_iso(),
            "actor": actor,
            "agentId": agent_id,
            "action": action,
            "ok": api_ok,
            "detail": "Dispatched to Wazuh Manager" if api_ok else str(api_res.get("error") or "Manager offline"),
        }
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_wazuh", _default_wazuh_doc())
            logs = list(doc.get("actionLogs") or [])
            logs.insert(0, log_entry)
            doc["actionLogs"] = logs[:120]
            _save_state_doc(conn, "infra_wazuh", doc)
        return jsonify(ok=api_ok, log=log_entry, apiResponse=api_res), (200 if api_ok else 502)

    @app.post("/api/endpoint/host-action")
    @admin_required
    def endpoint_host_action():
        body = request.get_json(silent=True) or {}
        op = str(body.get("op") or "status").lower()
        if op not in ("status", "start", "install_start", "stop", "restart"):
            return jsonify(error="Unsupported Wazuh host action."), 400
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "endpoint")
            if guard:
                return guard
        res = updater_ipc({"action": "wazuh_manage", "op": op}, timeout=120)
        return jsonify(
            ok=bool(res.get("ok", False)),
            error="" if res.get("ok") else str(res.get("error") or "Host Bridge offline — run sudo bash setup-host-bridge.sh on Ubuntu server."),
            message=str(res.get("message") or ""),
            result=res,
        )

    @app.get("/api/endpoint/installer/<os_type>")
    @signed_in
    def endpoint_agent_installer(os_type):
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "endpoint")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_wazuh", _default_wazuh_doc())
        mgr = (doc.get("config") or {}).get("managerHost") or _detect_host_ip()
        group = re.sub(r"[^A-Za-z0-9_-]", "", str(request.args.get("group") or "default")) or "default"
        if os_type.lower() == "windows":
            script = f"""# Official Wazuh Agent Deployment Script (Windows PowerShell - Run as Admin)
$WazuhMgr = '{mgr}'
$Group = '{group}'
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.11.2-1.msi -OutFile "$env:TEMP\\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\\wazuh-agent.msi" /q WAZUH_MANAGER="$WazuhMgr" WAZUH_AGENT_GROUP="$Group" WAZUH_REGISTRATION_SERVER="$WazuhMgr"
NET START WazuhSvc
Write-Host "Official Wazuh Agent installed and connected to $WazuhMgr!" -ForegroundColor Green
"""
            return Response(script, mimetype="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=wazuh-agent-windows.ps1"})
        script = f"""#!/usr/bin/env bash
# Official Wazuh Agent Deployment Script (Ubuntu / Debian)
set -euo pipefail
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" >/etc/apt/sources.list.d/wazuh.list
apt-get update
WAZUH_MANAGER="{mgr}" WAZUH_AGENT_GROUP="{group}" apt-get install -y wazuh-agent
systemctl daemon-reload
systemctl enable --now wazuh-agent
echo "Official Wazuh Agent installed and connected to {mgr}!"
"""
        return Response(script, mimetype="text/x-shellscript; charset=utf-8", headers={"Content-Disposition": "attachment; filename=wazuh-agent-ubuntu.sh"})

    # =========================================================================
    # 4. QEMU-KVM NATIVE UBUNTU VIRTUALIZATION CONSOLE + ISO LIBRARY
    # =========================================================================

    def _collect_kvm_isos(doc, pxe_doc, host_isos_list=None):
        """Combine KVM uploaded ISOs, manually registered host paths, PXE store ISOs, and live host-discovered ISOs."""
        combined = []
        seen_paths = set()
        # 1. KVM uploaded / registered ISOs
        for it in (doc.get("isos") or []):
            if not isinstance(it, dict):
                continue
            iid = str(it.get("id") or "")
            fn = str(it.get("filename") or "")
            src = str(it.get("source") or "kvm-upload")
            if src == "registered":
                p = str(it.get("path") or "").strip()
            else:
                p = str(it.get("hostPath") or (kvm_iso_dir / iid / fn))
            if not p:
                continue
            key = p.replace("\\", "/")
            seen_paths.add(key)
            combined.append({
                "id": iid,
                "name": str(it.get("name") or fn or Path(p).name),
                "filename": fn or Path(p).name,
                "osFamily": str(it.get("osFamily") or "linux"),
                "fileSize": int(it.get("fileSize") or 0),
                "sha256": str(it.get("sha256") or ""),
                "path": p,
                "containerPath": str(kvm_iso_dir / iid / fn) if src != "registered" else p,
                "source": src,
                "uploadedAt": str(it.get("uploadedAt") or it.get("createdAt") or ""),
                "deletable": True,
            })
        # 2. PXE Store ISOs
        for i in (pxe_doc.get("images") or []):
            if not isinstance(i, dict) or not i.get("filename"):
                continue
            p = str(pxe_dir / str(i.get("id") or "") / str(i.get("filename") or ""))
            key = p.replace("\\", "/")
            if key in seen_paths:
                continue
            seen_paths.add(key)
            combined.append({
                "id": "pxe-" + str(i.get("id") or ""),
                "name": str(i.get("name") or i.get("filename")),
                "filename": str(i.get("filename")),
                "osFamily": str(i.get("osFamily") or "linux"),
                "fileSize": int(i.get("fileSize") or 0),
                "sha256": str(i.get("sha256") or ""),
                "path": p,
                "source": "pxe-store",
                "uploadedAt": str(i.get("updatedAt") or i.get("createdAt") or ""),
                "deletable": False,
            })
        # 3. Live host-discovered ISOs (/var/lib/libvirt/isos, /var/lib/libvirt/images, etc.)
        for hi in (host_isos_list or []):
            if not isinstance(hi, dict) or not hi.get("path"):
                continue
            p = str(hi["path"])
            key = p.replace("\\", "/")
            if key in seen_paths:
                continue
            # Avoid duplicating an uploaded KVM ISO already listed by filename
            if any(x.get("filename") == hi.get("filename") and x.get("source") in ("kvm-upload", "pxe-store") for x in combined):
                continue
            seen_paths.add(key)
            combined.append({
                "id": "host-" + hashlib.md5(key.encode("utf-8")).hexdigest()[:8],
                "name": str(hi.get("name") or hi.get("filename")),
                "filename": str(hi.get("filename") or Path(p).name),
                "osFamily": "windows" if "win" in str(hi.get("filename") or "").lower() else "linux",
                "fileSize": int(hi.get("sizeBytes") or 0),
                "sha256": "",
                "path": p,
                "source": str(hi.get("source") or "host-libvirt"),
                "uploadedAt": str(hi.get("modifiedAt") or ""),
                "deletable": False,
            })
        return combined

    @app.get("/api/kvm/overview")
    @signed_in
    def kvm_overview():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            pxe_doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())

        host_info = updater_ipc({"action": "kvm_info"}, timeout=8)
        vms_res = updater_ipc({"action": "kvm_list_vms"}, timeout=10)
        host_isos_res = updater_ipc({"action": "kvm_list_isos"}, timeout=8) if host_info.get("ok") else {}
        replica_map = doc.get("replicaMap") or {}

        saved_specs = {v.get("name"): v for v in (doc.get("vms") or []) if isinstance(v, dict) and v.get("name")}
        if vms_res.get("ok") and vms_res.get("available", True) and isinstance(vms_res.get("vms"), list):
            live_vms = vms_res["vms"]
            live_names = set()
            merged = []
            for lv in live_vms:
                nm = lv.get("name")
                live_names.add(nm)
                sp = saved_specs.get(nm) or {}
                item = dict(lv)
                if not item.get("diskGb") and sp.get("diskGb"):
                    item["diskGb"] = sp["diskGb"]
                if not item.get("isoPath") and sp.get("isoPath"):
                    item["isoPath"] = sp["isoPath"]
                if not item.get("network") and sp.get("network"):
                    item["network"] = sp["network"]
                merged.append(item)
            # Keep pending specs not yet provisioned on libvirt so user can click Start/Provision or Delete
            for nm, sp in saved_specs.items():
                if nm not in live_names and sp.get("source") == "northstar-spec":
                    merged.append(sp)
            vms = merged
            with db_fn() as conn:
                doc["vms"] = vms
                if host_info.get("ok"):
                    doc["hostInfo"] = host_info
                _save_state_doc(conn, "infra_kvm", doc)
        else:
            vms = doc.get("vms") or []
            if not host_info.get("ok"):
                host_info = {
                    **(doc.get("hostInfo") or {}),
                    "available": False,
                    "bridgeConnected": False,
                    "note": host_info.get("error") or "Host Bridge (northstar-updater.service) is not connected on Ubuntu.",
                }

        for vm in vms:
            rm = replica_map.get(vm.get("name")) or {}
            vm["haReplica"] = bool(rm.get("enabled"))
            vm["haLastSync"] = rm.get("lastSyncedAt") or ""
            vm["haStatus"] = rm.get("status") or ("Protected" if rm.get("enabled") else "Local Only")

        avail_isos = _collect_kvm_isos(doc, pxe_doc, (host_isos_res or {}).get("isos") if isinstance(host_isos_res, dict) else [])
        rep_cnt = sum(1 for v in vms if v.get("haReplica"))
        return jsonify(
            ok=True,
            config=doc.get("config") or {},
            host=host_info,
            hostInfo=host_info,
            vms=vms,
            isos=avail_isos,
            pxeIsos=avail_isos,
            availableIsos=avail_isos,
            summary={
                "totalVms": len(vms),
                "runningVms": sum(1 for v in vms if str(v.get("state") or "").lower() == "running"),
                "stoppedVms": sum(1 for v in vms if str(v.get("state") or "").lower() != "running"),
                "replicatedVms": rep_cnt,
                "haReplicaCount": rep_cnt,
                "isoCount": len(avail_isos),
            },
        )

    @app.get("/api/kvm/isos")
    @signed_in
    def kvm_list_isos():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            pxe_doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
        host_isos_res = updater_ipc({"action": "kvm_list_isos"}, timeout=8)
        isos = _collect_kvm_isos(doc, pxe_doc, (host_isos_res or {}).get("isos") if isinstance(host_isos_res, dict) else [])
        return jsonify(ok=True, isos=isos, hostAvailable=bool((host_isos_res or {}).get("ok")))

    @app.post("/api/kvm/isos/upload")
    @signed_in
    def kvm_upload_iso():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard
        f = request.files.get("file")
        if not f or not f.filename:
            return jsonify(error="Select an ISO or disk image file (.iso, .img, .qcow2, .raw) to upload."), 400
        safe_fn = secure_filename(f.filename) or f"image-{uuid.uuid4().hex[:6]}.iso"
        ext = Path(safe_fn).suffix.lower()
        if ext not in (".iso", ".img", ".qcow2", ".raw"):
            return jsonify(error=f"Unsupported KVM image extension '{ext}'. Allowed: .iso, .img, .qcow2, .raw."), 400
        iso_id = f"iso-{uuid.uuid4().hex[:8]}"
        name = str(request.form.get("name") or Path(safe_fn).stem).strip()[:120]
        os_family = str(request.form.get("osFamily") or ("windows" if "win" in safe_fn.lower() else "linux")).lower()[:24]
        target_dir = kvm_iso_dir / iso_id
        target_dir.mkdir(parents=True, exist_ok=True)
        dest = target_dir / safe_fn
        h = hashlib.sha256()
        total = 0
        with open(dest, "wb") as out:
            while True:
                chunk = f.stream.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                h.update(chunk)
                total += len(chunk)
        sha_hex = h.hexdigest()
        # Ask Ubuntu host bridge to stage into /var/lib/libvirt/isos so AppArmor/libvirt-qemu can mount it cleanly
        sync_res = updater_ipc({"action": "kvm_sync_iso", "path": str(dest)}, timeout=30)
        host_path = str((sync_res or {}).get("hostPath") or dest)
        rec = {
            "id": iso_id,
            "name": name,
            "filename": safe_fn,
            "osFamily": os_family,
            "fileSize": total,
            "sha256": sha_hex,
            "path": str(dest),
            "hostPath": host_path,
            "source": "kvm-upload",
            "uploadedAt": _now_iso(),
        }
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            isos = list(doc.get("isos") or [])
            isos.insert(0, rec)
            doc["isos"] = isos
            _save_state_doc(conn, "infra_kvm", doc)
        return jsonify(ok=True, iso=rec, hostSynced=bool((sync_res or {}).get("ok"))), 201

    @app.post("/api/kvm/isos/register")
    @signed_in
    def kvm_register_iso():
        body = request.get_json(silent=True) or {}
        iso_path = str(body.get("path") or "").strip()[:300]
        if not iso_path or not iso_path.startswith("/") or ".." in iso_path:
            return jsonify(error="Enter a valid absolute Ubuntu host path (e.g. /var/lib/libvirt/images/ubuntu-24.04.iso)."), 400
        fn = Path(iso_path).name
        if Path(fn).suffix.lower() not in (".iso", ".img", ".qcow2", ".raw"):
            return jsonify(error="File path must end with .iso, .img, .qcow2, or .raw."), 400
        name = str(body.get("name") or Path(fn).stem).strip()[:120]
        os_family = str(body.get("osFamily") or ("windows" if "win" in fn.lower() else "linux")).lower()[:24]
        iso_id = f"isoreg-{uuid.uuid4().hex[:8]}"
        rec = {
            "id": iso_id,
            "name": name,
            "filename": fn,
            "osFamily": os_family,
            "fileSize": 0,
            "sha256": "",
            "path": iso_path,
            "hostPath": iso_path,
            "source": "registered",
            "uploadedAt": _now_iso(),
        }
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            isos = [x for x in (doc.get("isos") or []) if x.get("path") != iso_path]
            isos.insert(0, rec)
            doc["isos"] = isos
            _save_state_doc(conn, "infra_kvm", doc)
        return jsonify(ok=True, iso=rec), 201

    @app.delete("/api/kvm/isos/<iso_id>")
    @signed_in
    def kvm_delete_iso(iso_id):
        safe_id = re.sub(r"[^A-Za-z0-9._-]", "", iso_id)[:64]
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            isos = list(doc.get("isos") or [])
            target = next((x for x in isos if x.get("id") == safe_id), None)
            if not target:
                return jsonify(error="ISO record not found."), 404
            doc["isos"] = [x for x in isos if x.get("id") != safe_id]
            _save_state_doc(conn, "infra_kvm", doc)
        if target.get("source") != "registered":
            shutil.rmtree(kvm_iso_dir / safe_id, ignore_errors=True)
        return jsonify(ok=True, deletedId=safe_id)

    @app.post("/api/kvm/vms/create")
    @signed_in
    def kvm_create_vm():
        body = request.get_json(silent=True) or {}
        name = re.sub(r"[^A-Za-z0-9._-]", "-", str(body.get("name") or "").strip())[:60]
        if not name or len(name) < 2:
            return jsonify(error="Enter a valid VM name (letters, numbers, hyphens)."), 400
        vcpus = max(1, min(64, int(body.get("vcpus") or 2)))
        ram_mb = max(512, min(262144, int(body.get("ramMb") or 2048)))
        disk_gb = max(8, min(4096, int(body.get("diskGb") or 40)))
        iso_path = str(body.get("isoPath") or "").strip()[:300]
        bridge = re.sub(r"[^A-Za-z0-9._:-]", "", str(body.get("network") or body.get("bridge") or "default"))[:48] or "default"
        uefi = bool(body.get("uefi", True))
        autostart = bool(body.get("autostart", False))
        ha_replica = bool(body.get("haReplica", False))
        os_variant = re.sub(r"[^A-Za-z0-9._-]", "", str(body.get("osVariant") or "generic"))[:40] or "generic"

        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard

        res = updater_ipc(
            {
                "action": "kvm_create_vm",
                "name": name,
                "vcpus": vcpus,
                "ramMb": ram_mb,
                "diskGb": disk_gb,
                "isoPath": iso_path,
                "network": bridge,
                "bridge": bridge,
                "uefi": uefi,
                "autostart": autostart,
                "osVariant": os_variant,
            },
            timeout=180,
        )
        host_ok = bool(res.get("ok") and res.get("available", True))
        vm_rec = {
            "name": name,
            "state": "running" if host_ok else "defined (pending host)",
            "vcpus": vcpus,
            "ramMb": ram_mb,
            "diskGb": disk_gb,
            "isoPath": res.get("isoPath") or iso_path,
            "network": bridge,
            "bridge": bridge,
            "osVariant": os_variant,
            "autostart": autostart,
            "haReplica": ha_replica,
            "source": "libvirt" if host_ok else "northstar-spec",
            "lastError": "" if host_ok else str(res.get("error") or "Host Bridge standby"),
        }
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            if ha_replica:
                rmap = dict(doc.get("replicaMap") or {})
                rmap[name] = {"enabled": True, "status": "Queued for Peer Sync", "lastSyncedAt": ""}
                doc["replicaMap"] = rmap
            vms = [v for v in (doc.get("vms") or []) if v.get("name") != name]
            vms.append(vm_rec)
            doc["vms"] = vms
            _save_state_doc(conn, "infra_kvm", doc)
        raw_err = str(res.get("error") or "Host Bridge standby")
        note = (
            f"VM '{name}' created and running on Ubuntu KVM!"
            if host_ok
            else f"VM '{name}' spec saved (pending host): {raw_err}" + ("" if "setup-host-bridge" in raw_err else " — Run 'sudo bash setup-host-bridge.sh' on Ubuntu host, then click Start.")
        )
        return jsonify(
            ok=True,
            vmName=name,
            vm=vm_rec,
            hostAvailable=bool(res.get("available", False)),
            provisionedLive=host_ok,
            note=note,
            result=res,
        ), 200

    @app.put("/api/kvm/vms/<vm_name>")
    @signed_in
    def kvm_edit_vm(vm_name):
        body = request.get_json(silent=True) or {}
        safe_vm = re.sub(r"[^A-Za-z0-9._-]", "", vm_name)[:64]
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            vms = list(doc.get("vms") or [])
            cur = next((v for v in vms if v.get("name") == safe_vm), None) or {"name": safe_vm, "source": "northstar-spec", "state": "defined (pending host)"}

            vcpus = max(1, min(64, int(body.get("vcpus") or cur.get("vcpus") or 2)))
            ram_mb = max(512, min(262144, int(body.get("ramMb") or cur.get("ramMb") or 2048)))
            disk_gb = max(8, min(4096, int(body.get("diskGb") or cur.get("diskGb") or 40)))
            network = re.sub(r"[^A-Za-z0-9._:-]", "", str(body.get("network") or body.get("bridge") or cur.get("network") or "default"))[:48] or "default"
            autostart = bool(body.get("autostart", cur.get("autostart", False)))
            eject_iso = bool(body.get("ejectIso", False))
            iso_path = "" if eject_iso else str(body.get("isoPath") if "isoPath" in body else (cur.get("isoPath") or "")).strip()[:300]
            os_variant = re.sub(r"[^A-Za-z0-9._-]", "", str(body.get("osVariant") or cur.get("osVariant") or "generic"))[:40] or "generic"
            ha_replica = bool(body.get("haReplica", cur.get("haReplica", False)))

        host_res = updater_ipc(
            {
                "action": "kvm_edit_vm",
                "name": safe_vm,
                "vcpus": vcpus,
                "ramMb": ram_mb,
                "diskGb": disk_gb,
                "network": network,
                "autostart": autostart,
                "isoPath": iso_path,
                "ejectIso": eject_iso,
            },
            timeout=60,
        )
        updated = dict(cur)
        updated.update({
            "name": safe_vm,
            "vcpus": vcpus,
            "ramMb": ram_mb,
            "diskGb": disk_gb,
            "network": network,
            "bridge": network,
            "autostart": autostart,
            "isoPath": iso_path,
            "osVariant": os_variant,
            "haReplica": ha_replica,
        })
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            vms = [updated if v.get("name") == safe_vm else v for v in (doc.get("vms") or [])]
            if not any(v.get("name") == safe_vm for v in vms):
                vms.append(updated)
            doc["vms"] = vms
            rmap = dict(doc.get("replicaMap") or {})
            rmap[safe_vm] = {
                "enabled": ha_replica,
                "status": "HA Standby Enabled" if ha_replica else "Local Only",
                "lastSyncedAt": (rmap.get(safe_vm) or {}).get("lastSyncedAt") or "",
                "updatedAt": _now_iso(),
            }
            doc["replicaMap"] = rmap
            _save_state_doc(conn, "infra_kvm", doc)

        live_ok = bool(host_res.get("ok"))
        applied = host_res.get("applied") or []
        warnings = host_res.get("warnings") or []
        msg = (
            f"Updated VM '{safe_vm}' on Ubuntu host ({', '.join(applied) or 'saved'})."
            if live_ok
            else f"Updated VM '{safe_vm}' specification in Northstar ({host_res.get('error') or 'pending host provisioning'})."
        )
        return jsonify(ok=True, vmName=safe_vm, vm=updated, hostApplied=live_ok, applied=applied, warnings=warnings, message=msg, result=host_res)

    @app.delete("/api/kvm/vms/<vm_name>")
    @signed_in
    def kvm_delete_vm(vm_name):
        safe_vm = re.sub(r"[^A-Za-z0-9._-]", "", vm_name)[:64]
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard
        res = updater_ipc({"action": "kvm_vm_action", "name": safe_vm, "op": "delete"}, timeout=60)
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            doc["vms"] = [v for v in (doc.get("vms") or []) if v.get("name") != safe_vm]
            (doc.get("replicaMap") or {}).pop(safe_vm, None)
            _save_state_doc(conn, "infra_kvm", doc)
        msg = f"Deleted VM '{safe_vm}' from Ubuntu libvirt & Northstar." if res.get("ok") else f"Removed pending VM '{safe_vm}' from Northstar."
        return jsonify(ok=True, vmName=safe_vm, hostDeleted=bool(res.get("ok")), message=msg, result=res)

    @app.post("/api/kvm/vms/<vm_name>/action")
    @signed_in
    def kvm_vm_action(vm_name):
        body = request.get_json(silent=True) or {}
        op = str(body.get("op") or "").strip().lower()
        if op not in ("start", "provision", "shutdown", "destroy", "reboot", "suspend", "resume", "autostart_on", "autostart_off", "delete"):
            return jsonify(error=f"Unsupported VM action '{op}'."), 400
        safe_vm = re.sub(r"[^A-Za-z0-9._-]", "", vm_name)[:64]
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            spec = next((v for v in (doc.get("vms") or []) if v.get("name") == safe_vm), None)

        if op == "delete":
            res = updater_ipc({"action": "kvm_vm_action", "name": safe_vm, "op": "delete"}, timeout=60)
            with db_fn() as conn:
                doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
                doc["vms"] = [v for v in (doc.get("vms") or []) if v.get("name") != safe_vm]
                (doc.get("replicaMap") or {}).pop(safe_vm, None)
                _save_state_doc(conn, "infra_kvm", doc)
            msg = f"Deleted VM '{safe_vm}' from Ubuntu libvirt & Northstar." if res.get("ok") else f"Removed pending VM '{safe_vm}' from Northstar."
            return jsonify(ok=True, vmName=safe_vm, op=op, message=msg, result=res)

        # If starting/provisioning a pending spec (or domain not found), auto-provision on host first!
        if op == "provision" or (op == "start" and spec and spec.get("source") == "northstar-spec"):
            res = updater_ipc(
                {
                    "action": "kvm_create_vm",
                    "name": safe_vm,
                    "vcpus": int(spec.get("vcpus") or 2) if spec else 2,
                    "ramMb": int(spec.get("ramMb") or 2048) if spec else 2048,
                    "diskGb": int(spec.get("diskGb") or 40) if spec else 40,
                    "isoPath": str(spec.get("isoPath") or "") if spec else "",
                    "network": str(spec.get("network") or spec.get("bridge") or "default") if spec else "default",
                    "autostart": bool(spec.get("autostart", False)) if spec else False,
                    "osVariant": str(spec.get("osVariant") or "generic") if spec else "generic",
                },
                timeout=180,
            )
            if res.get("ok") and spec:
                with db_fn() as conn:
                    doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
                    for v in (doc.get("vms") or []):
                        if v.get("name") == safe_vm:
                            v["state"] = "running"
                            v["source"] = "libvirt"
                            v["lastError"] = ""
                    _save_state_doc(conn, "infra_kvm", doc)
        else:
            res = updater_ipc({"action": "kvm_vm_action", "name": safe_vm, "op": op}, timeout=60)

        ok_flag = bool(res.get("ok", False))
        err_msg = "" if ok_flag else str(res.get("error") or "Host Bridge offline — run 'sudo bash setup-host-bridge.sh' on the Ubuntu server.")
        return jsonify(ok=ok_flag, vmName=safe_vm, op=op, error=err_msg, message=(f"VM {safe_vm}: {op} completed." if ok_flag else err_msg), result=res)

    @app.route("/api/kvm/vms/<vm_name>/snapshots", methods=["GET", "POST", "DELETE"])
    @signed_in
    def kvm_vm_snapshots(vm_name):
        safe_vm = re.sub(r"[^A-Za-z0-9._-]", "", vm_name)[:64]
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard
        if request.method == "GET":
            res = updater_ipc({"action": "kvm_snapshots", "op": "list", "name": safe_vm}, timeout=20)
            return jsonify(ok=bool(res.get("ok", False)), snapshots=res.get("snapshots") or [], result=res)
        body = request.get_json(silent=True) or {}
        snap_name = re.sub(r"[^A-Za-z0-9._-]", "-", str(body.get("snapshotName") or body.get("snapshot") or f"snap-{int(time.time())}"))[:60]
        if request.method == "POST":
            op = "revert" if str(body.get("op") or "") == "revert" else "create"
            res = updater_ipc({"action": "kvm_snapshots", "op": op, "name": safe_vm, "snapshotName": snap_name}, timeout=90)
            return jsonify(ok=bool(res.get("ok", False)), error="" if res.get("ok") else str(res.get("error") or "Host Bridge offline"), result=res)
        res = updater_ipc({"action": "kvm_snapshots", "op": "delete", "name": safe_vm, "snapshotName": snap_name}, timeout=60)
        return jsonify(ok=bool(res.get("ok", False)), error="" if res.get("ok") else str(res.get("error") or "Host Bridge offline"), result=res)

    @app.post("/api/kvm/vms/<vm_name>/replica")
    @signed_in
    def kvm_toggle_replica(vm_name):
        body = request.get_json(silent=True) or {}
        safe_vm = re.sub(r"[^A-Za-z0-9._-]", "", vm_name)[:64]
        enabled = bool(body.get("enabled", True))
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            rmap = dict(doc.get("replicaMap") or {})
            rmap[safe_vm] = {
                "enabled": enabled,
                "status": "HA Standby Enabled" if enabled else "Local Only",
                "lastSyncedAt": (rmap.get(safe_vm) or {}).get("lastSyncedAt") or "",
                "updatedAt": _now_iso(),
            }
            doc["replicaMap"] = rmap
            _save_state_doc(conn, "infra_kvm", doc)
        return jsonify(ok=True, vmName=safe_vm, replica=rmap[safe_vm])

    @app.post("/api/kvm/vms/<vm_name>/console")
    @signed_in
    def kvm_vm_console(vm_name):
        safe_vm = re.sub(r"[^A-Za-z0-9._-]", "", vm_name)[:64]
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "kvm")
            if guard:
                return guard
        res = updater_ipc({"action": "kvm_console_token", "name": safe_vm}, timeout=15)
        return jsonify(
            ok=bool(res.get("ok", False)),
            vmName=safe_vm,
            vncPort=res.get("vncPort"),
            vncDisplay=res.get("vncDisplay") or "",
            lanIp=res.get("lanIp") or _detect_host_ip(),
            error="" if res.get("ok") else str(res.get("error") or "Host Bridge offline or VM not running."),
            console=res,
        )

    # =========================================================================
    # 5. HIGH-AVAILABILITY (HA) CLUSTER + REAL-TIME REPLICATION + AUTO-UPDATER
    # =========================================================================

    @app.get("/api/cluster/overview")
    @signed_in
    def cluster_overview():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "cluster")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
            kvm_doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
        safe = {k: v for k, v in doc.items() if k != "clusterSecretEnc"}
        safe["hasClusterSecret"] = bool(doc.get("clusterSecretEnc"))
        safe["hostIp"] = _detect_host_ip()
        safe["floatingVip"] = safe.get("vipAddress") or ""
        safe["replicateModules"] = safe.get("modulesReplicate") or {}
        safe["replicatedVmCount"] = sum(1 for v in (kvm_doc.get("replicaMap") or {}).values() if v.get("enabled"))
        peers = []
        for p in safe.get("peers") or []:
            pp = dict(p)
            pp.setdefault("id", pp.get("nodeId") or "")
            pp.setdefault("name", pp.get("nodeName") or pp.get("nodeId") or "Peer")
            pp.setdefault("lastSeenAt", pp.get("lastHeartbeatAt") or "")
            peers.append(pp)
        safe["peers"] = peers
        au_mods = (safe.get("autoUpdate") or {}).get("modules") or {}
        upd_avail = sum(1 for m in (au_mods.values() if isinstance(au_mods, dict) else au_mods) if isinstance(m, dict) and m.get("updateAvailable"))
        return jsonify(
            ok=True,
            cluster=safe,
            summary={
                "role": safe.get("role") or "standalone",
                "peerCount": len(peers),
                "onlinePeers": sum(1 for p in peers if p.get("status") == "online"),
                "updatesAvailable": upd_avail,
            },
        )

    @app.put("/api/cluster/config")
    @admin_required
    def cluster_save_config():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "cluster")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
            if "nodeName" in body:
                doc["nodeName"] = str(body.get("nodeName") or doc["nodeName"]).strip()[:80]
            if "role" in body and str(body["role"]) in ("standalone", "primary", "replica"):
                doc["role"] = str(body["role"])
            if "selfUrl" in body:
                doc["selfUrl"] = str(body.get("selfUrl") or "").strip()[:200]
            if "syncIntervalSec" in body:
                doc["syncIntervalSec"] = max(5, min(300, int(body.get("syncIntervalSec") or 15)))
            vip_in = body.get("vipAddress") if "vipAddress" in body else body.get("floatingVip")
            if vip_in is not None:
                doc["vipAddress"] = str(vip_in or "").strip()[:64]
            if "vipInterface" in body:
                doc["vipInterface"] = re.sub(r"[^A-Za-z0-9._:-]", "", str(body.get("vipInterface") or "eth0"))[:32] or "eth0"
            if "vrid" in body:
                doc["vrid"] = max(1, min(255, int(body.get("vrid") or 51)))
            rep_in = body.get("modulesReplicate") if isinstance(body.get("modulesReplicate"), dict) else body.get("replicateModules")
            if isinstance(rep_in, dict):
                mr = dict(doc.get("modulesReplicate") or {})
                for k in ("northstar", "pxe", "remotedesk", "wazuh", "kvm", "ssh"):
                    if k in rep_in:
                        mr[k] = bool(rep_in[k])
                doc["modulesReplicate"] = mr
            if doc["role"] == "primary" and not doc.get("clusterId"):
                doc["clusterId"] = "cls-" + uuid.uuid4().hex[:10]
                doc["clusterSecretEnc"] = _enc_secret(app_secret, "cluster-secret", secrets.token_hex(32))
            _save_state_doc(conn, "infra_cluster", doc)
        vip_res = {}
        if body.get("applyVip") and doc.get("vipAddress"):
            vip_res = updater_ipc({
                "action": "cluster_setup_vip",
                "role": doc["role"],
                "vipAddress": doc["vipAddress"],
                "interface": doc["vipInterface"],
                "vrid": doc["vrid"],
            }, timeout=30)
        safe = {k: v for k, v in doc.items() if k != "clusterSecretEnc"}
        safe["hasClusterSecret"] = bool(doc.get("clusterSecretEnc"))
        return jsonify(ok=True, cluster=safe, vipResult=vip_res)

    @app.post("/api/cluster/accept-join")
    def cluster_accept_join():
        """Called by Node 2 during installation/setup OR Settings->Cluster Join with Node 1's Admin username & password."""
        body = request.get_json(silent=True) or {}
        admin_user = str(body.get("username") or body.get("adminUsername") or "").strip()
        admin_pass = str(body.get("password") or body.get("adminPassword") or "")
        peer_url = str(body.get("peerUrl") or body.get("selfUrl") or "").strip().rstrip("/")
        peer_name = str(body.get("nodeName") or "Northstar-Replica").strip()[:80]
        peer_id = str(body.get("nodeId") or f"node-{uuid.uuid4().hex[:8]}").strip()[:64]
        if not admin_user or not admin_pass:
            return jsonify(error="Primary administrator username and password are required."), 400

        with db_fn() as conn:
            users = _get_state_doc(conn, "manual_users", [])
            adm = next(
                (u for u in users if isinstance(u, dict) and u.get("enabled", True) and u.get("role") == "Administrator" and str(u.get("username") or "").casefold() == admin_user.casefold()),
                None,
            )
            if not adm or not adm.get("password_hash") or not check_password_hash(str(adm["password_hash"]), admin_pass):
                return jsonify(error="Invalid Primary Administrator credentials."), 401

            doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
            if not doc.get("clusterId"):
                doc["clusterId"] = "cls-" + uuid.uuid4().hex[:10]
            secret_plain = _dec_secret(app_secret, "cluster-secret", doc.get("clusterSecretEnc") or "")
            if not secret_plain:
                secret_plain = secrets.token_hex(32)
                doc["clusterSecretEnc"] = _enc_secret(app_secret, "cluster-secret", secret_plain)
            doc["role"] = "primary"
            peers = [p for p in (doc.get("peers") or []) if p.get("nodeId") != peer_id and p.get("url") != peer_url]
            peers.append({
                "nodeId": peer_id,
                "nodeName": peer_name,
                "url": peer_url,
                "role": "replica",
                "status": "online",
                "lastHeartbeatAt": _now_iso(),
                "joinedAt": _now_iso(),
            })
            doc["peers"] = peers
            logs = list(doc.get("syncLogs") or [])
            logs.insert(0, {"at": _now_iso(), "event": "peer_joined", "detail": f"Replica node '{peer_name}' ({peer_url or peer_id}) joined cluster."})
            doc["syncLogs"] = logs[:100]
            _save_state_doc(conn, "infra_cluster", doc)

            # Build full initial state snapshot for zero-config replication
            snapshot = {}
            rows = conn.execute("SELECT key, value FROM app_state").fetchall()
            for r in rows:
                k = str(r[0])
                if k != "infra_cluster":
                    snapshot[k] = r[1]

        return jsonify(
            ok=True,
            clusterId=doc["clusterId"],
            clusterSecret=secret_plain,
            primaryNodeId=doc["nodeId"],
            primaryNodeName=doc["nodeName"],
            vipAddress=doc.get("vipAddress") or "",
            syncRev=int(doc.get("syncRev") or 1),
            modulesReplicate=doc.get("modulesReplicate") or {},
            snapshot=snapshot,
        )

    def _do_join_cluster(primary_url, username, password, node_name="", vip_address=""):
        purl = str(primary_url or "").strip().rstrip("/")
        if not purl:
            return False, {"error": "Enter Primary Server URL (e.g. https://192.168.130.31:8849)."}
        if not purl.startswith(("http://", "https://")):
            purl = "http://" + purl
        local_url = str(getattr(request, "host_url", "")).rstrip("/")
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
        nid = doc["nodeId"]
        nname = (node_name or doc["nodeName"] or "Northstar-Replica").strip()[:80]
        code, resp = _http_json(
            f"{purl}/api/cluster/accept-join",
            method="POST",
            payload={"username": username, "password": password, "peerUrl": local_url, "nodeId": nid, "nodeName": nname},
            timeout=25,
        )
        if code != 200 or not resp.get("ok"):
            return False, {"error": resp.get("error") or f"Could not join Primary server at {purl} (HTTP {code})."}

        with db_fn() as conn:
            snap = resp.get("snapshot") if isinstance(resp.get("snapshot"), dict) else {}
            for k, v in snap.items():
                if k != "infra_cluster":
                    _save_state_doc(conn, k, v)
            doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
            doc["nodeId"] = nid
            doc["nodeName"] = nname
            doc["role"] = "replica"
            doc["clusterId"] = str(resp.get("clusterId") or "")
            doc["clusterSecretEnc"] = _enc_secret(app_secret, "cluster-secret", str(resp.get("clusterSecret") or ""))
            doc["primaryUrl"] = purl
            doc["vipAddress"] = vip_address or str(resp.get("vipAddress") or "")
            doc["syncRev"] = int(resp.get("syncRev") or 1)
            doc["state"] = "healthy"
            doc["lastSyncAt"] = _now_iso()
            doc["peers"] = [{
                "nodeId": str(resp.get("primaryNodeId") or "primary"),
                "nodeName": str(resp.get("primaryNodeName") or "Primary"),
                "url": purl,
                "role": "primary",
                "status": "online",
                "lastHeartbeatAt": _now_iso(),
            }]
            if isinstance(resp.get("modulesReplicate"), dict):
                doc["modulesReplicate"] = resp["modulesReplicate"]
            logs = list(doc.get("syncLogs") or [])
            logs.insert(0, {"at": _now_iso(), "event": "joined_cluster", "detail": f"Synced {len(snap)} state tables from Primary {purl}."})
            doc["syncLogs"] = logs[:100]
            _save_state_doc(conn, "infra_cluster", doc)
        return True, {"ok": True, "clusterId": doc["clusterId"], "syncedKeys": len(snap), "keysSynced": len(snap), "role": "replica"}

    @app.post("/api/setup/join-cluster")
    def setup_join_cluster():
        """Available ONLY during first-time setup (setup.html) to deploy Server 2 directly as an HA Replica!"""
        if setup_complete_fn():
            return jsonify(error="Setup is already complete. Sign in and use Settings -> HA Cluster."), 409
        body = request.get_json(silent=True) or {}
        ok_j, res = _do_join_cluster(
            body.get("primaryUrl") or body.get("primary_url"),
            body.get("username") or body.get("adminUsername"),
            body.get("password") or body.get("adminPassword"),
            body.get("nodeName") or body.get("node_name") or "",
            body.get("vipAddress") or body.get("floatingVip") or "",
        )
        return jsonify(res), (200 if ok_j else 400)

    @app.post("/api/cluster/join")
    @admin_required
    def cluster_join_from_settings():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "cluster")
            if guard:
                return guard
        ok_j, res = _do_join_cluster(
            body.get("primaryUrl"),
            body.get("username") or body.get("adminUsername"),
            body.get("password") or body.get("adminPassword"),
            body.get("nodeName") or "",
            body.get("vipAddress") or body.get("floatingVip") or "",
        )
        return jsonify(res), (200 if ok_j else 400)

    def _verify_cluster_hmac(conn):
        doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
        secret_plain = _dec_secret(app_secret, "cluster-secret", doc.get("clusterSecretEnc") or "")
        sig = str(request.headers.get("X-Northstar-Cluster-Sig") or "")
        cid = str(request.headers.get("X-Northstar-Cluster-Id") or "")
        if not secret_plain or not cid or cid != doc.get("clusterId"):
            return None, "Invalid cluster ID or unconfigured secret."
        raw = request.get_data() or b"{}"
        expected = _sign_cluster_payload(secret_plain, raw)
        if not hmac.compare_digest(sig, expected):
            return None, "Invalid cluster HMAC signature."
        return doc, None

    @app.post("/api/cluster/heartbeat")
    def cluster_heartbeat():
        with db_fn() as conn:
            doc, err = _verify_cluster_hmac(conn)
            if err:
                return jsonify(error=err), 401
            body = request.get_json(silent=True) or {}
            pid = str(body.get("nodeId") or "")
            peer_rev = int(body.get("syncRev") or 0)
            peers = list(doc.get("peers") or [])
            found = False
            for p in peers:
                if p.get("nodeId") == pid:
                    p["status"] = "online"
                    p["syncRev"] = peer_rev
                    p["lastHeartbeatAt"] = _now_iso()
                    found = True
            if not found and pid:
                peers.append({"nodeId": pid, "nodeName": str(body.get("nodeName") or pid), "url": str(body.get("url") or ""), "role": str(body.get("role") or "replica"), "status": "online", "syncRev": peer_rev, "lastHeartbeatAt": _now_iso()})
            doc["peers"] = peers
            _save_state_doc(conn, "infra_cluster", doc)
            return jsonify(ok=True, nodeId=doc["nodeId"], role=doc["role"], syncRev=int(doc.get("syncRev") or 1), state=doc.get("state") or "healthy", serverNow=_now_iso())

    @app.get("/api/cluster/sync/export")
    def cluster_sync_export():
        with db_fn() as conn:
            doc, err = _verify_cluster_hmac(conn)
            if err:
                return jsonify(error=err), 401
            snapshot = {}
            for r in conn.execute("SELECT key, value FROM app_state").fetchall():
                if str(r[0]) != "infra_cluster":
                    snapshot[str(r[0])] = r[1]
            return jsonify(ok=True, syncRev=int(doc.get("syncRev") or 1), exportedAt=_now_iso(), snapshot=snapshot)

    @app.post("/api/cluster/sync/apply")
    def cluster_sync_apply():
        with db_fn() as conn:
            doc, err = _verify_cluster_hmac(conn)
            if err:
                return jsonify(error=err), 401
            body = request.get_json(silent=True) or {}
            snap = body.get("snapshot") if isinstance(body.get("snapshot"), dict) else {}
            in_rev = int(body.get("syncRev") or 0)
            applied = 0
            for k, v in snap.items():
                if k != "infra_cluster":
                    _save_state_doc(conn, k, v)
                    applied += 1
            doc["syncRev"] = max(int(doc.get("syncRev") or 1), in_rev)
            doc["lastSyncAt"] = _now_iso()
            doc["state"] = "healthy"
            _save_state_doc(conn, "infra_cluster", doc)
        return jsonify(ok=True, appliedKeys=applied, syncRev=doc["syncRev"])

    @app.post("/api/cluster/sync/now")
    @admin_required
    def cluster_sync_now():
        """Manually trigger full DB + PXE + RustDesk + Wazuh + KVM VM disk replication to peer(s) and reconcile."""
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "cluster")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
            kvm_doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            secret_plain = _dec_secret(app_secret, "cluster-secret", doc.get("clusterSecretEnc") or "")
            peers = list(doc.get("peers") or [])
            snapshot = {}
            for r in conn.execute("SELECT key, value FROM app_state").fetchall():
                if str(r[0]) != "infra_cluster":
                    snapshot[str(r[0])] = r[1]
            next_rev = int(doc.get("syncRev") or 1) + 1
            doc["syncRev"] = next_rev

        results = []
        for p in peers:
            purl = str(p.get("url") or "").rstrip("/")
            if not purl or not secret_plain:
                continue
            payload = {"syncRev": next_rev, "snapshot": snapshot}
            raw_b = json.dumps(payload).encode("utf-8")
            sig = _sign_cluster_payload(secret_plain, raw_b)
            code, resp = _http_json(
                f"{purl}/api/cluster/sync/apply",
                method="POST",
                payload=payload,
                headers={"X-Northstar-Cluster-Id": doc.get("clusterId") or "", "X-Northstar-Cluster-Sig": sig},
                timeout=25,
            )
            ok_p = code == 200 and bool(resp.get("ok"))
            p["status"] = "online" if ok_p else "unreachable"
            if ok_p:
                p["lastHeartbeatAt"] = _now_iso()
            results.append({"peer": p.get("nodeName"), "url": purl, "ok": ok_p, "detail": resp.get("error") or f"Synced {resp.get('appliedKeys', 0)} keys"})

        # Trigger host-level rsync for PXE ISOs, RustDesk keypair, Wazuh keys & KVM VM disks
        replicated_vms = [k for k, v in (kvm_doc.get("replicaMap") or {}).items() if v.get("enabled")]
        host_sync = updater_ipc({
            "action": "cluster_sync_infra",
            "peers": [p.get("url") for p in peers if p.get("url")],
            "modules": doc.get("modulesReplicate") or {},
            "replicatedVms": replicated_vms,
        }, timeout=120)

        with db_fn() as conn:
            doc["peers"] = peers
            doc["lastSyncAt"] = _now_iso()
            logs = list(doc.get("syncLogs") or [])
            logs.insert(0, {"at": _now_iso(), "event": "manual_sync", "detail": f"Rev {next_rev} · Peers={len(results)} · VMs={len(replicated_vms)}"})
            doc["syncLogs"] = logs[:100]
            _save_state_doc(conn, "infra_cluster", doc)
        return jsonify(ok=True, syncRev=next_rev, peerResults=results, hostSync=host_sync)

    # --- Multi-Module Upstream Auto-Updater with Live ETA Notifications ---

    def _normalize_update_modules_list(au):
        mods = au.get("modules") or {}
        out = []
        if isinstance(mods, dict):
            for k, v in mods.items():
                if not isinstance(v, dict):
                    continue
                out.append({
                    "id": str(v.get("id") or k),
                    "name": str(v.get("name") or v.get("label") or k),
                    "image": str(v.get("image") or ""),
                    "currentVersion": str(v.get("currentVersion") or v.get("current") or "installed"),
                    "latestVersion": str(v.get("latestVersion") or v.get("latest") or "latest"),
                    "updateAvailable": bool(v.get("updateAvailable")),
                    "estMinutes": int(v.get("estMinutes") or v.get("etaMin") or 2),
                })
        elif isinstance(mods, list):
            for v in mods:
                if isinstance(v, dict):
                    out.append({
                        "id": str(v.get("id") or "mod"),
                        "name": str(v.get("name") or v.get("label") or v.get("id") or "Module"),
                        "image": str(v.get("image") or ""),
                        "currentVersion": str(v.get("currentVersion") or v.get("current") or "installed"),
                        "latestVersion": str(v.get("latestVersion") or v.get("latest") or "latest"),
                        "updateAvailable": bool(v.get("updateAvailable")),
                        "estMinutes": int(v.get("estMinutes") or v.get("etaMin") or 2),
                    })
        return out

    @app.get("/api/infra/updates/status")
    @signed_in
    def infra_updates_status():
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
        au = doc.get("autoUpdate") or {}
        host_st = updater_ipc({"action": "status"}, timeout=5)
        pol = {
            "notifyOnUpdate": au.get("notifyOnUpdate", True) is not False,
            "autoApply": bool(au.get("autoApply", not au.get("notifyOnly", True))),
            "maintenanceWindow": str(au.get("maintenanceWindow") or "02:00-04:00"),
        }
        return jsonify(
            ok=True,
            modules=_normalize_update_modules_list(au),
            policy=pol,
            lastCheckedAt=au.get("lastCheckedAt") or "",
            autoUpdate=au,
            hostUpdater=host_st,
        )

    @app.put("/api/infra/updates/policy")
    @admin_required
    def infra_updates_policy():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "cluster")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
            au = dict(doc.get("autoUpdate") or {})
            if "enabled" in body:
                au["enabled"] = bool(body.get("enabled"))
            if "notifyOnly" in body:
                au["notifyOnly"] = bool(body.get("notifyOnly"))
            if "notifyOnUpdate" in body:
                au["notifyOnUpdate"] = bool(body.get("notifyOnUpdate"))
            if "autoApply" in body:
                au["autoApply"] = bool(body.get("autoApply"))
                au["notifyOnly"] = not bool(body.get("autoApply"))
            if "checkIntervalHours" in body:
                au["checkIntervalHours"] = max(1, min(168, int(body.get("checkIntervalHours") or 6)))
            if "maintenanceWindow" in body:
                au["maintenanceWindow"] = str(body.get("maintenanceWindow") or "02:00-04:00")[:32]
            doc["autoUpdate"] = au
            _save_state_doc(conn, "infra_cluster", doc)
        return jsonify(ok=True, autoUpdate=au)

    @app.post("/api/infra/updates/check")
    @signed_in
    def infra_updates_check():
        host_res = updater_ipc({"action": "infra_check_updates"}, timeout=60)
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
            au = dict(doc.get("autoUpdate") or {})
            mods = dict(au.get("modules") or {})
            updates_found = []
            raw_mods = host_res.get("modules") if host_res.get("ok") else None
            if isinstance(raw_mods, list):
                for info in raw_mods:
                    if not isinstance(info, dict):
                        continue
                    mid = str(info.get("id") or "")
                    if not mid:
                        continue
                    entry = dict(mods.get(mid) or {})
                    entry.update(info)
                    entry.setdefault("label", entry.get("name") or mid)
                    entry.setdefault("latest", entry.get("latestVersion") or "latest")
                    entry.setdefault("etaMin", int(entry.get("estMinutes") or 2))
                    mods[mid] = entry
                    if entry.get("updateAvailable"):
                        updates_found.append(entry)
            elif isinstance(raw_mods, dict):
                for mk, info in raw_mods.items():
                    if isinstance(info, dict):
                        entry = dict(mods.get(mk) or {})
                        entry.update(info)
                        entry.setdefault("id", mk)
                        entry.setdefault("label", entry.get("name") or mk)
                        mods[mk] = entry
                        if entry.get("updateAvailable"):
                            updates_found.append(entry)
            au["modules"] = mods
            au["lastCheckedAt"] = _now_iso()
            doc["autoUpdate"] = au
            _save_state_doc(conn, "infra_cluster", doc)

            for m_info in updates_found:
                eta = int(m_info.get("estMinutes") or m_info.get("etaMin") or 2)
                lbl = m_info.get("name") or m_info.get("label") or m_info.get("id")
                lat = m_info.get("latestVersion") or m_info.get("latest") or "new"
                record_notification(conn, {
                    "eventKey": f"infra-upd:{m_info.get('id') or m_info.get('image')}:{lat}:{datetime.now(timezone.utc).date().isoformat()}",
                    "kind": "infra_update",
                    "level": "info",
                    "title": f"Update Available: {lbl}",
                    "body": f"New official release {lat} published · est. ~{eta} min (settings & data preserved).",
                    "targetView": "cluster",
                    "createdAt": _now_iso(),
                })
        return jsonify(
            ok=True,
            modules=_normalize_update_modules_list(au),
            notified=updates_found,
            autoUpdate=au,
            updatesFound=len(updates_found),
            hostResult=host_res,
        )

    @app.post("/api/infra/updates/apply")
    @admin_required
    def infra_updates_apply():
        body = request.get_json(silent=True) or {}
        raw_t = str(body.get("moduleId") or body.get("module") or "all").strip().lower()
        target = "northstar_core" if raw_t == "northstar" else raw_t
        if target not in ("all", "northstar_core", "pxe", "rustdesk", "guacamole", "wazuh", "kvm", "onlyoffice"):
            return jsonify(error="Unsupported module update target."), 400
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "cluster")
            if guard:
                return guard
        res = updater_ipc({"action": "infra_apply_update", "moduleId": target, "module": target}, timeout=120)
        return jsonify(ok=bool(res.get("ok", False)), module=target, result=res)

    # =========================================================================
    # 6. CROSS-PLATFORM LIVE WEB SSH TERMINAL (PARAMIKO PTY + SSE + SFTP)
    # =========================================================================

    @app.get("/ssh-terminal")
    @signed_in
    def serve_ssh_terminal_page():
        fp = app_dir / "ssh_terminal.html"
        if not fp.is_file():
            return "ssh_terminal.html not found", 404
        return send_from_directory(fp.parent, fp.name)

    @app.get("/api/ssh/overview")
    @signed_in
    def ssh_overview():
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "ssh")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_ssh", _default_ssh_doc())
            assets = _get_state_doc(conn, "assets", [])
        safe_profiles = []
        for p in doc.get("profiles") or []:
            row = {k: v for k, v in p.items() if k not in ("passwordEnc", "privateKeyEnc")}
            row["name"] = row.get("name") or row.get("label") or f"{row.get('username','')}@{row.get('host','')}"
            row["label"] = row.get("label") or row["name"]
            row["hasPassword"] = bool(p.get("passwordEnc"))
            row["hasPrivateKey"] = bool(p.get("privateKeyEnc"))
            row["hasSecret"] = bool(p.get("passwordEnc") or p.get("privateKeyEnc"))
            safe_profiles.append(row)
        with _SSH_LOCK:
            active_sessions = [
                {"id": sid, "host": s["host"], "port": s["port"], "username": s["username"], "label": s["label"], "startedAt": s["startedAt"], "alive": bool(s.get("alive"))}
                for sid, s in _SSH_SESSIONS.items()
                if s.get("owner") == _current_user_key()
            ]
        return jsonify(
            ok=True,
            paramikoReady=paramiko is not None,
            paramikoAvailable=paramiko is not None,
            profiles=safe_profiles,
            snippets=doc.get("snippets") or [],
            activeSessions=active_sessions,
            auditLogs=(doc.get("auditLogs") or [])[:60],
            sshCapableAssets=[
                {"tag": a.get("tag"), "name": a.get("name"), "type": a.get("type"), "subtype": a.get("subtype") or "", "ip": a.get("ipAddress") or "", "status": a.get("ipStatus") or a.get("status") or "", "site": a.get("site") or ""}
                for a in assets
                if isinstance(a, dict) and (a.get("ipAddress") or a.get("ip"))
            ][:250],
        )

    @app.post("/api/ssh/profiles")
    @signed_in
    def ssh_upsert_profile():
        body = request.get_json(silent=True) or {}
        host = str(body.get("host") or "").strip()[:120]
        uname = str(body.get("username") or "").strip()[:80]
        if not host or not uname:
            return jsonify(error="Host/IP and SSH Username are required."), 400
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "ssh")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_ssh", _default_ssh_doc())
            profiles = list(doc.get("profiles") or [])
            pid = str(body.get("id") or "").strip() or f"sshp-{uuid.uuid4().hex[:8]}"
            existing = next((x for x in profiles if x.get("id") == pid), None)
            rec = dict(existing or {})
            lbl = str(body.get("name") or body.get("label") or f"{uname}@{host}").strip()[:120]
            rec.update({
                "id": pid,
                "name": lbl,
                "label": lbl,
                "assetTag": str(body.get("assetTag") or rec.get("assetTag") or "").strip()[:64],
                "host": host,
                "port": max(1, min(65535, int(body.get("port") or rec.get("port") or 22))),
                "username": uname,
                "authType": "key" if str(body.get("authType") or rec.get("authType") or "password") == "key" else "password",
                "osType": str(body.get("osType") or rec.get("osType") or "ubuntu").lower()[:24],
                "startupCmd": str(body.get("startupCmd") or rec.get("startupCmd") or "").strip()[:240],
                "owner": _current_user_key(),
                "updatedAt": _now_iso(),
            })
            if body.get("password"):
                rec["passwordEnc"] = _enc_secret(app_secret, "ssh-cred", str(body.get("password")))
            if body.get("privateKey"):
                rec["privateKeyEnc"] = _enc_secret(app_secret, "ssh-key", str(body.get("privateKey")))
            if existing:
                profiles = [rec if x.get("id") == pid else x for x in profiles]
            else:
                profiles.append(rec)
            doc["profiles"] = profiles
            _save_state_doc(conn, "infra_ssh", doc)
        safe = {k: v for k, v in rec.items() if k not in ("passwordEnc", "privateKeyEnc")}
        safe["hasPassword"] = bool(rec.get("passwordEnc"))
        safe["hasPrivateKey"] = bool(rec.get("privateKeyEnc"))
        safe["hasSecret"] = bool(rec.get("passwordEnc") or rec.get("privateKeyEnc"))
        return jsonify(ok=True, profile=safe), 201

    @app.delete("/api/ssh/profiles/<profile_id>")
    @signed_in
    def ssh_delete_profile(profile_id):
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "ssh")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_ssh", _default_ssh_doc())
            doc["profiles"] = [x for x in (doc.get("profiles") or []) if x.get("id") != profile_id]
            _save_state_doc(conn, "infra_ssh", doc)
        return jsonify(ok=True)

    @app.post("/api/ssh/sessions")
    @signed_in
    def ssh_open_session():
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _require_pin_unlocked(conn, "ssh")
            if guard:
                return guard
            doc = _get_state_doc(conn, "infra_ssh", _default_ssh_doc())

        profile = None
        pid = str(body.get("profileId") or "").strip()
        asset_tag = str(body.get("assetTag") or "").strip()
        if pid:
            profile = next((x for x in (doc.get("profiles") or []) if x.get("id") == pid), None)
        elif asset_tag:
            profile = next((x for x in (doc.get("profiles") or []) if str(x.get("assetTag") or "").lower() == asset_tag.lower()), None)

        host = str(body.get("host") or (profile or {}).get("host") or "").strip()
        port = max(1, min(65535, int(body.get("port") or (profile or {}).get("port") or 22)))
        uname = str(body.get("username") or (profile or {}).get("username") or "").strip()
        pwd = str(body.get("password") or "") or _dec_secret(app_secret, "ssh-cred", (profile or {}).get("passwordEnc") or "")
        pkey_txt = str(body.get("privateKey") or "") or _dec_secret(app_secret, "ssh-key", (profile or {}).get("privateKeyEnc") or "")
        cols = max(40, min(260, int(body.get("cols") or 120)))
        rows = max(12, min(100, int(body.get("rows") or 34)))
        label = str(body.get("label") or (profile or {}).get("label") or f"{uname}@{host}")

        if not host or not uname:
            return jsonify(error="SSH Host/IP and Username are required."), 400
        if paramiko is None:
            return jsonify(error="Paramiko SSH engine is not installed in this Python runtime. Install requirements.txt (paramiko==3.5.1)."), 503

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            connect_kwargs = {
                "hostname": host,
                "port": port,
                "username": uname,
                "timeout": 12,
                "banner_timeout": 12,
                "auth_timeout": 12,
                "allow_agent": False,
                "look_for_keys": False,
            }
            if pkey_txt:
                loaded_key = None
                for kcls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
                    try:
                        loaded_key = kcls.from_private_key(io.StringIO(pkey_txt), password=pwd or None)
                        break
                    except Exception:
                        continue
                if loaded_key is None:
                    return jsonify(error="Could not parse SSH private key (supports Ed25519, RSA, ECDSA)."), 400
                connect_kwargs["pkey"] = loaded_key
            else:
                connect_kwargs["password"] = pwd
            client.connect(**connect_kwargs)
            transport = client.get_transport()
            if transport is not None:
                try:
                    transport.set_keepalive(25)
                except Exception:
                    pass
            chan = client.invoke_shell(term="xterm-256color", width=cols, height=rows)
            chan.settimeout(0.04)
        except Exception as exc:
            try:
                client.close()
            except Exception:
                pass
            return jsonify(error=f"SSH connection to {uname}@{host}:{port} failed: {exc}"), 502

        sess_id = "ssh-" + uuid.uuid4().hex[:10]
        out_q = queue.Queue(maxsize=1200)
        owner = _current_user_key()
        sess_obj = {
            "id": sess_id,
            "owner": owner,
            "flaskSid": str(session.get("sid") or ""),
            "authVerifiedAt": time.time(),
            "sendLock": threading.Lock(),
            "host": host,
            "port": port,
            "username": uname,
            "label": label,
            "client": client,
            "channel": chan,
            "queue": out_q,
            "alive": True,
            "startedAt": _now_iso(),
            "lastActivity": time.time(),
        }

        def _reader():
            try:
                while sess_obj["alive"] and not chan.closed:
                    try:
                        chunk = chan.recv(65536)
                        if not chunk:
                            break
                        sess_obj["lastActivity"] = time.time()
                        text = chunk.decode("utf-8", errors="replace")
                        try:
                            out_q.put_nowait(text)
                        except queue.Full:
                            try:
                                out_q.get_nowait()
                                out_q.put_nowait(text)
                            except Exception:
                                pass
                    except socket.timeout:
                        if chan.exit_status_ready() and not chan.recv_ready():
                            break
                        continue
            except Exception:
                pass
            finally:
                sess_obj["alive"] = False
                try:
                    out_q.put_nowait(None)
                except Exception:
                    pass
                try:
                    chan.close()
                    client.close()
                except Exception:
                    pass

        threading.Thread(target=_reader, daemon=True).start()
        with _SSH_LOCK:
            _SSH_SESSIONS[sess_id] = sess_obj

        startup_cmd = str((profile or {}).get("startupCmd") or "").strip()
        if startup_cmd:
            try:
                with sess_obj["sendLock"]:
                    chan.sendall((startup_cmd + "\r").encode("utf-8"))
            except Exception:
                pass

        actor = (session.get("profile") or {}).get("name") or owner
        with db_fn() as conn:
            doc = _get_state_doc(conn, "infra_ssh", _default_ssh_doc())
            logs = list(doc.get("auditLogs") or [])
            logs.insert(0, {"at": _now_iso(), "actor": actor, "target": f"{uname}@{host}:{port}", "assetTag": asset_tag or (profile or {}).get("assetTag") or "", "sessionId": sess_id})
            doc["auditLogs"] = logs[:150]
            _save_state_doc(conn, "infra_ssh", doc)

        return jsonify(ok=True, sessionId=sess_id, label=label, host=host, port=port, username=uname), 201

    def _get_owned_ssh(sess_id):
        with _SSH_LOCK:
            s = _SSH_SESSIONS.get(sess_id)
        if not s or (s.get("owner") != _current_user_key() and not session.get("is_admin")):
            return None
        return s

    @app.get("/api/ssh/sessions/<sess_id>/stream")
    @signed_in
    def ssh_stream_output(sess_id):
        s = _get_owned_ssh(sess_id)
        if not s:
            return jsonify(error="SSH session not found."), 404

        def _gen():
            yield f"data: {json.dumps({'type': 'connected', 'label': s['label']})}\n\n"
            while True:
                try:
                    item = s["queue"].get(timeout=15)
                    if item is None:
                        yield f"data: {json.dumps({'type': 'closed'})}\n\n"
                        break
                    # Coalesce any immediately buffered output chunks into one zero-lag SSE frame
                    chunks = [item]
                    closed_after = False
                    for _ in range(32):
                        try:
                            nxt = s["queue"].get_nowait()
                        except queue.Empty:
                            break
                        if nxt is None:
                            closed_after = True
                            break
                        chunks.append(nxt)
                    yield f"data: {json.dumps({'type': 'data', 'text': ''.join(chunks)})}\n\n"
                    if closed_after:
                        yield f"data: {json.dumps({'type': 'closed'})}\n\n"
                        break
                except queue.Empty:
                    if not s.get("alive"):
                        yield f"data: {json.dumps({'type': 'closed'})}\n\n"
                        break
                    yield ": keepalive\n\n"

        return Response(stream_with_context(_gen()), mimetype="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.post("/api/ssh/sessions/<sess_id>/input")
    def ssh_send_input(sess_id):
        # Fast-path verified session check: avoids hitting Postgres on every keystroke
        # while strictly validating the signed Flask cookie & re-verifying against DB every 15s.
        profile = session.get("profile")
        cur_sid = str(session.get("sid") or "").strip()
        if not profile or not cur_sid:
            return jsonify(error="sign_in_required"), 401
        s = _get_owned_ssh(sess_id)
        if not s or not s.get("alive"):
            return jsonify(error="SSH session is closed."), 404
        now_ts = time.time()
        if s.get("flaskSid") != cur_sid or (now_ts - float(s.get("authVerifiedAt") or 0)) > 15.0:
            # Re-verify active session against DB
            with db_fn() as conn:
                row = conn.execute("SELECT username FROM user_sessions WHERE sid=%s", (cur_sid,)).fetchone()
                if not row or str(row[0]).casefold() != str(profile.get("username", "")).casefold():
                    return jsonify(error="session_expired_sign_in_again"), 401
            s["flaskSid"] = cur_sid
            s["authVerifiedAt"] = now_ts
        body = request.get_json(silent=True) or {}
        data = str(body.get("data") or "")
        if data:
            try:
                raw = data.encode("utf-8")
                lock = s.get("sendLock")
                if lock:
                    with lock:
                        s["channel"].sendall(raw)
                else:
                    s["channel"].sendall(raw)
                s["lastActivity"] = now_ts
            except Exception as exc:
                return jsonify(error=str(exc)), 500
        return jsonify(ok=True)

    @app.post("/api/ssh/sessions/<sess_id>/resize")
    @signed_in
    def ssh_resize(sess_id):
        s = _get_owned_ssh(sess_id)
        if not s or not s.get("alive"):
            return jsonify(error="SSH session is closed."), 404
        body = request.get_json(silent=True) or {}
        cols = max(40, min(260, int(body.get("cols") or 120)))
        rows = max(12, min(100, int(body.get("rows") or 34)))
        try:
            s["channel"].resize_pty(width=cols, height=rows)
        except Exception:
            pass
        return jsonify(ok=True)

    @app.post("/api/ssh/sessions/<sess_id>/close")
    @signed_in
    def ssh_close_session(sess_id):
        s = _get_owned_ssh(sess_id)
        if not s:
            return jsonify(ok=True)
        s["alive"] = False
        try:
            s["channel"].close()
            s["client"].close()
        except Exception:
            pass
        with _SSH_LOCK:
            _SSH_SESSIONS.pop(sess_id, None)
        return jsonify(ok=True)

    @app.get("/api/ssh/sessions/<sess_id>/sftp/list")
    @signed_in
    def ssh_sftp_list(sess_id):
        s = _get_owned_ssh(sess_id)
        if not s or not s.get("alive"):
            return jsonify(error="SSH session is closed."), 404
        req_path = str(request.args.get("path") or ".").strip() or "."
        try:
            sftp = s["client"].open_sftp()
            try:
                resolved = sftp.normalize(req_path)
                entries = []
                for attr in sftp.listdir_attr(resolved):
                    is_dir = bool(attr.st_mode and (attr.st_mode & 0o040000))
                    entries.append({"name": attr.filename, "isDir": is_dir, "size": int(attr.st_size or 0), "mtime": int(attr.st_mtime or 0)})
                entries.sort(key=lambda x: (not x["isDir"], x["name"].lower()))
                return jsonify(ok=True, path=resolved, entries=entries[:300])
            finally:
                sftp.close()
        except Exception as exc:
            return jsonify(error=f"SFTP list failed: {exc}"), 500

    @app.get("/api/infra/overview-metrics")
    @signed_in
    def infra_overview_metrics():
        """Safe numeric-only counts for Overview dashboard tiles (no secrets, works while PIN locked)."""
        with db_fn() as conn:
            pxe_doc = _get_state_doc(conn, "infra_pxe", _default_pxe_doc())
            rd_doc = _get_state_doc(conn, "infra_remotedesk", _default_remotedesk_doc())
            wz_doc = _get_state_doc(conn, "infra_wazuh", _default_wazuh_doc())
            kvm_doc = _get_state_doc(conn, "infra_kvm", _default_kvm_doc())
            ssh_doc = _get_state_doc(conn, "infra_ssh", _default_ssh_doc())
            cl_doc = _get_state_doc(conn, "infra_cluster", _default_cluster_doc(app_secret))
            nas_doc = _get_state_doc(conn, "infra_nas", {})
            docs_doc = _get_state_doc(conn, "infra_docs", {})
        pxe_imgs = pxe_doc.get("images") or []
        rd_peers = rd_doc.get("peers") or []
        wz_agents = wz_doc.get("agents") or []
        wz_alerts = wz_doc.get("alerts") or []
        kvm_vms = kvm_doc.get("vms") or []
        ssh_profs = ssh_doc.get("profiles") or []
        cl_peers = cl_doc.get("peers") or []
        nas_shares = nas_doc.get("shares") or []
        nas_snaps = nas_doc.get("snapshots") or []
        docs_items = [x for x in (docs_doc.get("items") or []) if not x.get("trashed")]
        au_mods = (cl_doc.get("autoUpdate") or {}).get("modules") or {}
        upd_list = list(au_mods.values()) if isinstance(au_mods, dict) else (au_mods if isinstance(au_mods, list) else [])
        return jsonify(
            ok=True,
            pxe={"images": len(pxe_imgs), "hosts": len(pxe_doc.get("hosts") or []), "enabled": bool((pxe_doc.get("config") or {}).get("enabled"))},
            remotedesk={"peers": len(rd_peers), "sessions": len(rd_doc.get("sessions") or [])},
            endpoint={"agents": len(wz_agents), "active": sum(1 for a in wz_agents if str(a.get("status") or "").lower() == "active"), "criticalAlerts": sum(1 for al in wz_alerts if int(al.get("level") or 0) >= 10)},
            kvm={"vms": len(kvm_vms), "running": sum(1 for v in kvm_vms if str(v.get("state") or "").lower() == "running"), "haReplicas": sum(1 for v in (kvm_doc.get("replicaMap") or {}).values() if isinstance(v, dict) and v.get("enabled"))},
            ssh={"profiles": len(ssh_profs), "activeSessions": len(_SSH_SESSIONS)},
            cluster={"role": cl_doc.get("role") or "standalone", "peers": len(cl_peers), "onlinePeers": sum(1 for p in cl_peers if p.get("status") == "online"), "updatesPending": sum(1 for m in upd_list if isinstance(m, dict) and m.get("updateAvailable"))},
            nas={"shares": len(nas_shares), "snapshots": len(nas_snaps), "replicaPeers": len((nas_doc.get("replication") or {}).get("peers") or [])},
            docs={"files": sum(1 for x in docs_items if x.get("itemType") == "file"), "folders": sum(1 for x in docs_items if x.get("itemType") == "folder")},
        )

    # Expose helper functions for unit/backend tests
    app.infra_helpers = {
        "pxe_overview": pxe_overview,
        "pxe_save_config": pxe_save_config,
        "pxe_upsert_image": pxe_upsert_image,
        "pxe_upsert_host": pxe_upsert_host,
        "pxe_serve_menu": pxe_serve_menu,
        "infra_pin_status": infra_pin_status,
        "infra_pin_get_policy": infra_pin_get_policy,
        "infra_pin_save_policy": infra_pin_save_policy,
        "infra_pin_list_users": infra_pin_list_users,
        "infra_pin_issue_code": infra_pin_issue_code,
        "infra_pin_set_temp_pin": infra_pin_set_temp_pin,
        "infra_pin_setup": infra_pin_setup,
        "infra_pin_unlock": infra_pin_unlock,
        "infra_pin_lock": infra_pin_lock,
        "infra_pin_admin_reset": infra_pin_admin_reset,
        "check_global_module_pin": check_global_module_pin,
        "remotedesk_overview": remotedesk_overview,
        "remotedesk_save_config": remotedesk_save_config,
        "remotedesk_upsert_peer": remotedesk_upsert_peer,
        "remotedesk_auto_register": remotedesk_auto_register,
        "remotedesk_launch": remotedesk_launch,
        "remotedesk_download_installer": remotedesk_download_installer,
        "endpoint_overview": endpoint_overview,
        "endpoint_save_config": endpoint_save_config,
        "endpoint_agent_installer": endpoint_agent_installer,
        "kvm_overview": kvm_overview,
        "kvm_list_isos": kvm_list_isos,
        "kvm_upload_iso": kvm_upload_iso,
        "kvm_register_iso": kvm_register_iso,
        "kvm_delete_iso": kvm_delete_iso,
        "kvm_create_vm": kvm_create_vm,
        "kvm_edit_vm": kvm_edit_vm,
        "kvm_delete_vm": kvm_delete_vm,
        "kvm_vm_action": kvm_vm_action,
        "kvm_toggle_replica": kvm_toggle_replica,
        "cluster_overview": cluster_overview,
        "cluster_save_config": cluster_save_config,
        "cluster_accept_join": cluster_accept_join,
        "cluster_sync_now": cluster_sync_now,
        "infra_updates_status": infra_updates_status,
        "infra_updates_policy": infra_updates_policy,
        "infra_updates_check": infra_updates_check,
        "ssh_overview": ssh_overview,
        "ssh_upsert_profile": ssh_upsert_profile,
        "ssh_delete_profile": ssh_delete_profile,
        "ssh_send_input": ssh_send_input,
        "ssh_get_visibility": ssh_get_visibility,
        "ssh_save_visibility": ssh_save_visibility,
    }
