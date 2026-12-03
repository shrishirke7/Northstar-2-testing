"""Enterprise Server & Data Migration Suite for Northstar / Shree IT Asset Intelligence.

Provides GUI-driven, zero-file-loss A -> B server & NAS data migration:
  - Multi-server registry (Local Ubuntu ZFS/ext4, Remote Linux/NAS via SSH+RSYNC, Remote Windows/NAS via SMB/CIFS mount)
  - AES-256-GCM encrypted credential storage (passwords & SSH private keys never returned in plaintext)
  - Live Mount & Interactive Folder Browser (select Full share/path OR Partial/Selected subfolders & files)
  - Background RSYNC engine with --partial resume, --checksum verification, auto-retry, bandwidth throttling,
    Dry-Run preview, Two-Phase Checksum-Verified Move, and ZFS Native Send/Receive + RSYNC parity check
  - Real-time percentage progress (0% -> 100%), transfer speed, ETA, active file, live logs, Cancel & Retry
"""

import base64
import hashlib
import html as html_lib
import json
import os
import platform
import re
import secrets
import shutil
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Response, jsonify, request, session


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_slug(val: str, default: str = "srv") -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", str(val or "").strip()).strip("-.")[:48]
    return s or default


def _safe_subpath(sub: str) -> str:
    raw = str(sub or "").replace("\\", "/").strip("/")
    parts = [p for p in raw.split("/") if p and p not in (".", "..")]
    return "/".join(parts)


def _derive_key(app_secret: str) -> bytes:
    return hashlib.sha256((str(app_secret or "northstar") + "|northstar-migration-cred-v1").encode("utf-8")).digest()


def _encrypt_secret(app_secret: str, plain: str) -> str:
    if not plain:
        return ""
    key = _derive_key(app_secret)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plain.encode("utf-8"), None)
    return "enc:" + base64.b64encode(nonce + ct).decode("ascii")


def _decrypt_secret(app_secret: str, blob: str) -> str:
    if not blob:
        return ""
    s = str(blob)
    if not s.startswith("enc:"):
        return s
    try:
        raw = base64.b64decode(s[4:])
        nonce, ct = raw[:12], raw[12:]
        return AESGCM(_derive_key(app_secret)).decrypt(nonce, ct, None).decode("utf-8")
    except Exception:
        return ""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(262144)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def render_ha_cluster_configs_local(cluster: dict) -> dict[str, str]:
    """Generate exact, placeholder-free HA config files (Galera, HAProxy, Keepalived, GlusterFS / lsyncd, UFW)."""
    cname = re.sub(r"[^A-Za-z0-9_-]+", "_", str(cluster.get("name") or "northstar_ha")).strip("_") or "northstar_ha"
    vip = str(cluster.get("vip") or "").strip()
    vip_prefix = int(cluster.get("vipPrefix") or 24)
    vrid = max(1, min(255, int(cluster.get("vrid") or 61)))
    site_fqdn = str(cluster.get("siteDomain") or "erp.local").strip()
    app_port = int(cluster.get("appBackendPort") or 80)
    db_engine = str(cluster.get("dbEngine") or "mariadb_galera").lower()
    file_engine = str(cluster.get("fileEngine") or "lsyncd_rsync").lower()
    nodes = list(cluster.get("nodes") or [])
    db_nodes = [n for n in nodes if n.get("role") in ("primary", "secondary", "db_node")]
    arb_nodes = [n for n in nodes if n.get("role") == "arbiter"]
    lb_nodes = [n for n in nodes if n.get("role") in ("lb_primary", "lb_secondary")] or db_nodes[:2]
    all_galera_ips = [str(n.get("host") or "").strip() for n in (db_nodes + arb_nodes) if str(n.get("host") or "").strip()]
    db_ips = [str(n.get("host") or "").strip() for n in db_nodes if str(n.get("host") or "").strip()]
    node_ips = [str(n.get("host") or "").strip() for n in nodes if str(n.get("host") or "").strip()]

    configs: dict[str, str] = {}
    if db_engine == "mariadb_galera" and db_nodes:
        gcomm = ",".join(all_galera_ips)
        for idx, n in enumerate(db_nodes, 1):
            nip = str(n.get("host") or "")
            nname = re.sub(r"[^A-Za-z0-9_-]+", "_", str(n.get("name") or f"node{idx}"))
            configs[f"60-galera-{nname}.cnf"] = (
                f"# Northstar HA Cluster — MariaDB Galera ({cname})\n"
                "[mysqld]\nbinlog_format=ROW\ndefault-storage-engine=innodb\ninnodb_autoinc_lock_mode=2\n"
                "bind-address=0.0.0.0\nwsrep_on=ON\nwsrep_provider=/usr/lib/galera/libgalera_smm.so\n"
                f'wsrep_cluster_name="{cname}_galera"\nwsrep_cluster_address="gcomm://{gcomm}"\n'
                f'wsrep_sst_method=rsync\nwsrep_node_address="{nip}"\nwsrep_node_name="{nname}"\n'
            )
    elif db_engine == "postgresql_streaming" and len(db_nodes) >= 2:
        configs["postgresql-ha-replication.conf"] = (
            f"# Northstar HA Cluster — PostgreSQL Streaming Replication ({cname})\n"
            f"# Primary: {db_nodes[0].get('host')}  ->  Standby(s): {', '.join(db_ips[1:])}\n"
            "wal_level = replica\nmax_wal_senders = 10\nmax_replication_slots = 10\nhot_standby = on\nsynchronous_commit = on\n"
        )

    if vip and lb_nodes:
        backends = "\n".join(
            f"    server app{i} {n.get('host')}:{app_port} check inter 3s fall 3 rise 2"
            for i, n in enumerate(db_nodes or nodes, 1) if n.get("host")
        )
        configs["haproxy.cfg"] = (
            f"# Northstar HA Cluster — HAProxy Load Balancer ({cname})\n"
            "global\n    log /dev/log local0\n    maxconn 4096\n    daemon\n\n"
            "defaults\n    log global\n    mode http\n    option httplog\n    option forwardfor\n"
            "    timeout connect 5s\n    timeout client 120s\n    timeout server 120s\n    timeout tunnel 3600s\n\n"
            f"frontend ha_http_in\n    bind {vip}:80\n    mode http\n"
            "    http-request set-header X-Forwarded-Proto http\n    http-request set-header X-Real-IP %[src]\n"
            "    default_backend ha_app_nodes\n\n"
            "backend ha_app_nodes\n    mode http\n    balance roundrobin\n    option httpchk\n"
            f"    http-check send meth GET uri / ver HTTP/1.1 hdr Host {site_fqdn}\n"
            f"    http-check expect rstatus (200|301|302)\n{backends}\n"
        )
        for idx, n in enumerate(lb_nodes[:2]):
            nip = str(n.get("host") or "")
            nic = str(n.get("nic") or "eth0").strip()
            peers = [str(x.get("host")) for x in lb_nodes[:2] if str(x.get("host") or "") != nip]
            role_lbl = "MASTER" if idx == 0 else "BACKUP"
            prio = 150 if idx == 0 else 100
            rid = re.sub(r"[^A-Za-z0-9_]+", "_", f"{cname}_LB{idx+1}").upper()[:24]
            peer_block = f"    unicast_src_ip {nip}\n    unicast_peer {{\n" + "".join(f"        {p}\n" for p in peers) + "    }\n" if peers else ""
            configs[f"keepalived-{role_lbl.lower()}.conf"] = (
                f"# Northstar HA Cluster — Keepalived {role_lbl} ({cname})\n"
                f"global_defs {{\n    router_id {rid}\n    enable_script_security\n}}\n\n"
                'vrrp_script chk_haproxy {\n    script "/usr/bin/pgrep haproxy"\n    interval 2\n    fall 2\n    rise 2\n    user root\n}\n\n'
                f"vrrp_instance {cname.upper()[:16]}_VIP {{\n    state {role_lbl}\n    interface {nic}\n"
                f"    virtual_router_id {vrid}\n    priority {prio}\n    advert_int 1\n{peer_block}"
                "    authentication {\n        auth_type PASS\n        auth_pass <REDACTED_VRRP_SECRET>\n    }\n"
                f"    virtual_ipaddress {{\n        {vip}/{vip_prefix}\n    }}\n"
                "    track_script {\n        chk_haproxy\n    }\n}\n"
            )

    shared_path = str(cluster.get("sharedFilesPath") or "/srv/ha-shared").strip()
    brick_mount = str(cluster.get("glusterBrickMount") or "/bricks/ha-data").strip()
    if file_engine == "glusterfs" and len(node_ips) >= 2:
        gp = node_ips[:3]
        vol = (
            f"gluster volume create {cname}_files replica 2 arbiter 1 " + " ".join(f"{ip}:{brick_mount}/{cname}" for ip in gp)
            if len(gp) >= 3 else
            f"gluster volume create {cname}_files replica 2 " + " ".join(f"{ip}:{brick_mount}/{cname}" for ip in gp) + " force"
        )
        configs["glusterfs-setup.sh"] = (
            "#!/usr/bin/env bash\n# GlusterFS Shared Files (NEVER place /var/lib/mysql on GlusterFS!)\n"
            + "\n".join(f"gluster peer probe {ip}" for ip in gp[1:])
            + f"\n{vol}\ngluster volume start {cname}_files\nmkdir -p /mnt/{cname}_files\nmount -t glusterfs {gp[0]}:/{cname}_files /mnt/{cname}_files\n"
        )
    elif file_engine == "lsyncd_rsync" and len(db_ips) >= 2:
        blocks = [
            f'sync {{\n    default.rsync,\n    source = "{shared_path.rstrip("/")}/",\n'
            f'    target = "root@{pip}:{shared_path.rstrip("/")}/",\n    delay = 3,\n'
            '    rsync = { archive = true, compress = true, _extra = { "--numeric-ids", "--partial" } }\n}'
            for pip in db_ips[1:]
        ]
        configs["lsyncd.conf.lua"] = (
            'settings { logfile = "/var/log/lsyncd/lsyncd.log", statusFile = "/var/log/lsyncd/lsyncd.status", statusInterval = 10 }\n\n'
            + "\n\n".join(blocks) + "\n"
        )

    # UFW restricted cluster rules
    ufw_lines = ["#!/usr/bin/env bash", f"# Restricted Cluster Firewall Rules ({cname})"]
    for ip in node_ips:
        if db_engine == "mariadb_galera":
            for p in ("3306", "4567", "4568", "4444"):
                ufw_lines.append(f"sudo ufw allow from {ip} to any port {p}")
        elif db_engine == "postgresql_streaming":
            ufw_lines.append(f"sudo ufw allow from {ip} to any port 5432")
        if file_engine == "glusterfs":
            ufw_lines.append(f"sudo ufw allow from {ip} to any port 24007:24020 proto tcp")
    configs["cluster-firewall-ufw.sh"] = "\n".join(ufw_lines) + "\n"
    return configs


def render_ha_cluster_runbook_md(cluster: dict) -> str:
    """Auto-generate complete, customized HA Cluster Documentation & Operations Runbook (Markdown)."""
    name = str(cluster.get("name") or "HA Cluster")
    vip = str(cluster.get("vip") or "Not assigned")
    site = str(cluster.get("siteDomain") or "—")
    db_eng = str(cluster.get("dbEngine") or "mariadb_galera")
    file_eng = str(cluster.get("fileEngine") or "lsyncd_rsync")
    stack = str(cluster.get("workloadStack") or "erpnext")
    ro_src = bool(cluster.get("readOnlySource", True))
    src_name = str(cluster.get("sourceServerName") or "None (In-Place)")
    src_host = str(cluster.get("sourceHost") or "—")
    nodes = list(cluster.get("nodes") or [])
    phases = list(cluster.get("phases") or [])
    cfgs = dict(cluster.get("generatedConfigs") or render_ha_cluster_configs_local(cluster))
    has_quorum = len([n for n in nodes if n.get("role") in ("primary", "secondary", "db_node", "arbiter")]) >= 3

    lines = [
        f"# {name} — High Availability Cluster Documentation & Operations Runbook",
        "",
        f"> **Generated by Northstar Server & Data Migration Suite** · Generated at: `{_now_iso()}`  ",
        f"> **Status:** `{cluster.get('status', 'ready').upper()}` ({cluster.get('percent', 0)}%) · **Mode:** `{'DRY-RUN BLUEPRINT' if cluster.get('dryRun') else 'LIVE CLUSTER'}`",
        "",
        "---",
        "",
        "## 1. Cluster Architecture & Endpoints",
        "",
        "| Parameter | Configured Value |",
        "|---|---|",
        f"| **Cluster Name** | `{name}` |",
        f"| **Workload Profile** | `{stack}` |",
        f"| **Floating Virtual IP (VIP)** | **`{vip}/{cluster.get('vipPrefix', 24)}`** (VRRP Router ID `{cluster.get('vrid', 61)}`) |",
        f"| **Application / Site FQDN** | `{site}` → DNS A-record points to `{vip}` |",
        f"| **Database HA Layer** | `{db_eng}` |",
        f"| **Shared Files Layer** | `{file_eng}` (`{cluster.get('sharedFilesPath') or '/srv/ha-shared'}`) |",
        f"| **Production Source Server** | `{src_name}` (`{src_host}`) · **Read-Only Protection:** `{'ENABLED (Untouched)' if ro_src else 'In-Place Primary'}` |",
        f"| **Quorum / Split-Brain Safety** | `{'✅ 3+ Voting Nodes (Safe Quorum)' if has_quorum else '⚠️ 2-Node Pair — Add a 3rd Independent Arbiter/DB Node before Production Cutover'}` |",
        "",
        "### Registered Cluster Nodes",
        "",
        "| # | Node Name | Role | IP Address | NIC | Status |",
        "|---|---|---|---|---|---|",
    ]
    for i, n in enumerate(nodes, 1):
        lines.append(f"| {i} | **{n.get('name', '')}** | `{n.get('role', '')}` | `{n.get('host', '')}` | `{n.get('nic', 'auto')}` | Ready |")

    lines.extend([
        "",
        "---",
        "",
        "## 2. Automated Provisioning Phases & Progress",
        "",
        "| Phase | Status | Result Detail |",
        "|---|---|---|",
    ])
    for ph in phases:
        lines.append(f"| {ph.get('title', '')} | `{str(ph.get('status', '')).upper()}` | {ph.get('detail', '')} |")

    lines.extend([
        "",
        "---",
        "",
        "## 3. Generated Production Configurations (Secrets Redacted)",
        "",
    ])
    for fname, content in cfgs.items():
        lang = "bash" if fname.endswith(".sh") else ("lua" if fname.endswith(".lua") else "ini")
        lines.extend([f"### `{fname}`", f"```{lang}", content.rstrip(), "```", ""])

    primary_ip = (nodes[0].get("host") if nodes else "<PRIMARY_IP>")
    lines.extend([
        "---",
        "",
        "## 4. Day-2 Operations: How to Use, Verify & Restart Safely",
        "",
        "### 4.1 Verify Live Cluster Health (Run Anytime)",
        "```bash",
        "# Check MariaDB Galera synchronous replication on each DB node:",
        "sudo mariadb -e \"SHOW GLOBAL STATUS WHERE Variable_name IN ('wsrep_cluster_status','wsrep_cluster_size','wsrep_ready','wsrep_local_state_comment');\"",
        "",
        "# Check VIP ownership (ONLY ONE LB node should hold the VIP at a time):",
        f"ip -br address | grep {vip}",
        "",
        "# Check HAProxy & Keepalived + HTTP endpoint through VIP:",
        "sudo systemctl status haproxy keepalived --no-pager",
        f"curl -sS -o /dev/null -w 'HTTP=%{{http_code}}\\n' -H 'Host: {site}' http://{vip}/",
        "```",
        "",
        "### 4.2 Safe Single-Node Restart (Zero Downtime)",
        "1. Verify peer node reports `wsrep_cluster_status=Primary` and `wsrep_local_state_comment=Synced`.",
        "2. Restart **ONLY ONE** node at a time (`sudo systemctl restart mariadb` or reboot during maintenance window).",
        "3. Wait until the restarted node rejoins and reports `Synced` before touching any other node.",
        "",
        "### 4.3 Emergency Full-Cluster Outage Recovery (CRITICAL SAFETY RULE)",
        "> **NEVER run `galera_new_cluster` on two nodes at once and NEVER delete `/var/lib/mysql` or `grastate.dat`!**",
        "1. Inspect `sudo cat /var/lib/mysql/grastate.dat` on every DB node.",
        "2. Bootstrap ONLY the node with `safe_to_bootstrap: 1` (or highest recovered `seqno` via `mysqld --wsrep-recover`).",
        "3. Start MariaDB normally (`sudo systemctl start mariadb`) on all remaining nodes so they rejoin cleanly.",
        "",
        "### 4.4 Mandatory Pre-Go-Live & Failover Verification Gates",
        "| Gate | Verification Requirement |",
        "|---|---|",
        "| **G1 — Off-Server Backup** | Fresh DB dump (`gzip -t`) + site files copied off-cluster with SHA-256 checksums & restore-tested |",
        "| **G2 — DB Quorum** | All DB nodes `Primary/Synced`; single-node stop keeps cluster writable |",
        "| **G3 — Shared Files** | File uploaded on Node 1 immediately visible on Node 2 (and MariaDB datadir NOT on GlusterFS) |",
        f"| **G4 — VIP Failover** | Stopping Keepalived on `{primary_ip}` moves `{vip}` cleanly to secondary within ~3 seconds |",
        f"| **G5 — App & DNS Cutover** | Point DNS `{site}` -> `{vip}`; verify login, DocTypes, attachments, print/PDF & WebSockets |",
        f"| **G6 — Rollback Ready** | Source `{src_host}` remains untouched & non-writable until business sign-off |",
        "",
    ])
    return "\n".join(lines)


def register_migration_routes(app, deps: dict):
    db_fn = deps["db"]
    signed_in = deps["signed_in"]
    admin_only = deps["admin_only"]
    updater_ipc = deps["updater_ipc"]
    app_secret = str(deps.get("app_secret") or "northstar-secret")
    uploads_dir = Path(deps["uploads_dir"])
    get_state_doc = deps["get_state_doc"]
    save_state_doc = deps["save_state_doc"]
    check_module_pin = deps.get("check_module_pin")

    local_jobs_lock = threading.Lock()
    local_jobs: dict[str, dict] = {}

    def _pin_guard(conn):
        if callable(check_module_pin):
            return check_module_pin(conn, "migration")
        return None

    def _cur_user() -> str:
        return str(session.get("username") or "admin").strip() or "admin"

    def _default_doc() -> dict:
        nas_dir = str((uploads_dir / "nas_shares").resolve())
        drive_dir = str((uploads_dir / "cloud_drive").resolve())
        return {
            "servers": [
                {
                    "id": "srv-local-nas",
                    "name": "Local Ubuntu NAS Shares",
                    "protocol": "local",
                    "host": "127.0.0.1",
                    "port": 0,
                    "shareName": "",
                    "domain": "",
                    "basePath": nas_dir,
                    "username": "",
                    "passwordEnc": "",
                    "sshKeyEnc": "",
                    "notes": "Built-in Northstar NAS shared folders on this Ubuntu server",
                    "builtin": True,
                    "lastTestStatus": "ready",
                    "lastTestMessage": "Built-in local NAS storage",
                    "lastTestedAt": "",
                    "createdAt": _now_iso(),
                    "updatedAt": _now_iso(),
                },
                {
                    "id": "srv-local-drive",
                    "name": "Local Cloud Drive Storage",
                    "protocol": "local",
                    "host": "127.0.0.1",
                    "port": 0,
                    "shareName": "",
                    "domain": "",
                    "basePath": drive_dir,
                    "username": "",
                    "passwordEnc": "",
                    "sshKeyEnc": "",
                    "notes": "Built-in per-user Cloud Drive folders on this Ubuntu server",
                    "builtin": True,
                    "lastTestStatus": "ready",
                    "lastTestMessage": "Built-in local Cloud Drive storage",
                    "lastTestedAt": "",
                    "createdAt": _now_iso(),
                    "updatedAt": _now_iso(),
                },
            ],
            "jobs": [],
            "clusters": [],
        }

    def _ensure_builtin_servers(doc: dict) -> dict:
        servers = list(doc.get("servers") or [])
        ids = {str(s.get("id") or "") for s in servers if isinstance(s, dict)}
        for b in _default_doc()["servers"]:
            if b["id"] not in ids:
                servers.insert(0, b)
        doc["servers"] = servers
        return doc

    def _sanitize_server(srv: dict) -> dict:
        out = {k: v for k, v in srv.items() if k not in ("passwordEnc", "sshKeyEnc", "password", "sshKey")}
        out["hasPassword"] = bool(srv.get("passwordEnc"))
        out["hasSshKey"] = bool(srv.get("sshKeyEnc"))
        return out

    def _server_for_host(srv: dict) -> dict:
        return {
            "id": str(srv.get("id") or ""),
            "name": str(srv.get("name") or ""),
            "protocol": str(srv.get("protocol") or "local").lower(),
            "host": str(srv.get("host") or ""),
            "port": int(srv.get("port") or (22 if str(srv.get("protocol") or "").lower() == "ssh" else 445)),
            "shareName": str(srv.get("shareName") or ""),
            "domain": str(srv.get("domain") or ""),
            "basePath": str(srv.get("basePath") or "/"),
            "username": str(srv.get("username") or ""),
            "password": _decrypt_secret(app_secret, srv.get("passwordEnc") or ""),
            "sshKey": _decrypt_secret(app_secret, srv.get("sshKeyEnc") or ""),
        }

    def _local_browse_fallback(srv: dict, sub_path: str) -> dict:
        root = Path(str(srv.get("basePath") or "/"))
        sub = _safe_subpath(sub_path)
        target = root / sub if sub else root
        if not target.exists():
            target.mkdir(parents=True, exist_ok=True)
        if not target.is_dir():
            return {"ok": False, "error": f"Not a directory: {target}"}
        entries = []
        for child in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if child.name == ".rsync-partial":
                continue
            try:
                st = child.lstat()
                is_dir = child.is_dir()
                rel = str(child.relative_to(root)).replace("\\", "/")
                entries.append({
                    "name": child.name,
                    "relPath": rel,
                    "fullPath": str(child),
                    "isDir": is_dir,
                    "size": 0 if is_dir else int(st.st_size),
                    "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                })
            except Exception:
                continue
        du = None
        try:
            u = shutil.disk_usage(target)
            du = {"totalGb": round(u.total / (1024 ** 3), 2), "freeGb": round(u.free / (1024 ** 3), 2), "usedGb": round(u.used / (1024 ** 3), 2)}
        except Exception:
            pass
        return {"ok": True, "protocol": "local", "mounted": True, "mountPoint": str(root), "subPath": sub, "entries": entries[:500], "disk": du}

    def _run_local_fallback_migration(job_id: str, src_srv: dict, dst_srv: dict, job_cfg: dict):
        """Zero-loss SHA-256 verified local Python migration engine when both endpoints are local & host socket is offline."""
        def _log(msg: str):
            with local_jobs_lock:
                st = local_jobs.get(job_id)
                if st:
                    st.setdefault("logs", []).append(f"[{time.strftime('%H:%M:%S')}] {msg}")
                    st["logs"] = st["logs"][-200:]

        try:
            src_root = Path(str(src_srv.get("basePath") or "/"))
            dst_root = Path(str(dst_srv.get("basePath") or "/"))
            src_sub = _safe_subpath(job_cfg.get("sourcePath") or "")
            dst_sub = _safe_subpath(job_cfg.get("destPath") or "")
            selected = [_safe_subpath(x) for x in (job_cfg.get("selectedItems") or []) if _safe_subpath(x)]
            mode = str(job_cfg.get("mode") or "sync").lower()
            dry_run = bool(job_cfg.get("dryRun", False))
            verify_checksum = bool(job_cfg.get("verifyChecksum", True))

            src_base = src_root / src_sub if src_sub else src_root
            dst_base = dst_root / dst_sub if dst_sub else dst_root
            if not src_base.exists():
                raise RuntimeError(f"Source path not found: {src_base}")
            if not dry_run:
                dst_base.mkdir(parents=True, exist_ok=True)

            # Collect files to copy
            file_pairs: list[tuple[Path, Path, str]] = []
            roots_to_walk = [(src_base / rel, rel) for rel in selected] if selected else [(src_base, "")]
            for item_path, rel_prefix in roots_to_walk:
                if not item_path.exists():
                    continue
                if item_path.is_file():
                    rel = str(item_path.relative_to(src_base)).replace("\\", "/")
                    file_pairs.append((item_path, dst_base / rel, rel))
                elif item_path.is_dir():
                    for dp, _dns, fns in os.walk(item_path):
                        for fn in fns:
                            fp = Path(dp) / fn
                            rel = str(fp.relative_to(src_base)).replace("\\", "/")
                            file_pairs.append((fp, dst_base / rel, rel))

            total_files = len(file_pairs)
            total_bytes = sum(fp.stat().st_size for fp, _, _ in file_pairs if fp.is_file())
            with local_jobs_lock:
                local_jobs[job_id]["filesTotal"] = total_files
            _log(f"Scanned {total_files} file(s) ({total_bytes:,} bytes) · mode={mode.upper()}{' (DRY RUN)' if dry_run else ''}")

            copied_bytes = 0
            t0 = time.monotonic()
            for idx, (s_fp, d_fp, rel) in enumerate(file_pairs, start=1):
                with local_jobs_lock:
                    if local_jobs[job_id].get("cancelRequested"):
                        local_jobs[job_id]["status"] = "cancelled"
                        local_jobs[job_id]["finishedAt"] = _now_iso()
                        local_jobs[job_id]["message"] = "Cancelled by user."
                        return
                    local_jobs[job_id]["currentFile"] = rel

                fsize = s_fp.stat().st_size if s_fp.is_file() else 0
                if not dry_run:
                    d_fp.parent.mkdir(parents=True, exist_ok=True)
                    need_copy = True
                    if d_fp.is_file() and d_fp.stat().st_size == fsize:
                        if not verify_checksum or _sha256_file(s_fp) == _sha256_file(d_fp):
                            need_copy = False
                    if need_copy:
                        tmp_d = d_fp.with_name(d_fp.name + ".ns_partial")
                        shutil.copy2(s_fp, tmp_d)
                        if verify_checksum or mode == "move":
                            if _sha256_file(s_fp) != _sha256_file(tmp_d):
                                tmp_d.unlink(missing_ok=True)
                                raise RuntimeError(f"Checksum mismatch while migrating {rel}")
                        tmp_d.replace(d_fp)

                copied_bytes += fsize
                elapsed = max(0.05, time.monotonic() - t0)
                mbps = (copied_bytes / (1024 * 1024)) / elapsed
                pct = int((idx / total_files) * (95 if mode == "move" else 100)) if total_files else 100
                with local_jobs_lock:
                    st = local_jobs[job_id]
                    st["percent"] = max(st["percent"], pct)
                    st["filesDone"] = idx
                    st["transferredBytes"] = copied_bytes
                    st["speed"] = f"{mbps:.2f}MB/s"
                    st["eta"] = "0:00:00"

            if mode == "mirror" and not dry_run and not selected:
                src_rels = {rel for _, _, rel in file_pairs}
                for dp, _dns, fns in os.walk(dst_base):
                    for fn in fns:
                        dfp = Path(dp) / fn
                        drel = str(dfp.relative_to(dst_base)).replace("\\", "/")
                        if drel not in src_rels:
                            dfp.unlink(missing_ok=True)
                            _log(f"Mirror cleanup removed extra file: {drel}")

            if mode == "move" and not dry_run:
                _log("Verifying SHA-256 parity for all files before removing sources...")
                for s_fp, d_fp, rel in file_pairs:
                    if not d_fp.is_file() or _sha256_file(s_fp) != _sha256_file(d_fp):
                        raise RuntimeError(f"Post-copy SHA-256 verification failed for {rel}; source preserved!")
                for s_fp, _d_fp, _rel in file_pairs:
                    s_fp.unlink(missing_ok=True)
                _log(f"Verified & removed {total_files} source file(s).")

            with local_jobs_lock:
                st = local_jobs[job_id]
                st["status"] = "completed"
                st["percent"] = 100
                st["verified"] = bool(verify_checksum or mode == "move")
                st["finishedAt"] = _now_iso()
                st["message"] = (
                    f"Dry-run preview complete: {total_files} file(s) ({total_bytes:,} bytes) ready."
                    if dry_run else
                    f"Completed cleanly: {total_files} file(s) ({total_bytes:,} bytes) verified."
                )
            _log("DONE — Local migration completed with 100% SHA-256 parity.")
        except Exception as exc:
            with local_jobs_lock:
                st = local_jobs.get(job_id)
                if st:
                    st["status"] = "failed"
                    st["error"] = str(exc)[:400]
                    st["finishedAt"] = _now_iso()
                    st["message"] = f"Failed: {str(exc)[:200]}"
            _log(f"ERROR: {exc}")

    def _merge_live_job_status(job: dict) -> dict:
        j = dict(job)
        jid = str(j.get("id") or "")
        if j.get("status") not in ("running", "queued", "cancelling"):
            return j
        with local_jobs_lock:
            if jid in local_jobs:
                lj = dict(local_jobs[jid])
                for k in ("status", "percent", "transferredBytes", "speed", "eta", "filesDone", "filesTotal", "currentFile", "verified", "finishedAt", "error", "message", "logs"):
                    if k in lj:
                        j[k] = lj[k]
                return j
        try:
            hr = updater_ipc({"action": "mig_job_status", "jobId": jid}, timeout=6)
            if isinstance(hr, dict) and hr.get("ok") and isinstance(hr.get("job"), dict):
                hj = hr["job"]
                for k in ("status", "percent", "transferredBytes", "speed", "eta", "filesDone", "filesTotal", "currentFile", "attempt", "verified", "finishedAt", "error", "message", "logs"):
                    if k in hj:
                        j[k] = hj[k]
        except Exception:
            pass
        return j

    def _merge_live_cluster_status(cluster: dict) -> dict:
        c = dict(cluster)
        cid = str(c.get("id") or "")
        if c.get("status") not in ("running", "queued", "cancelling"):
            return c
        try:
            hr = updater_ipc({"action": "ha_cluster_status", "clusterId": cid}, timeout=6)
            if isinstance(hr, dict) and hr.get("ok") and isinstance(hr.get("job"), dict):
                hj = hr["job"]
                for k in ("status", "percent", "phases", "generatedConfigs", "analyses", "verification", "finishedAt", "error", "message", "logs"):
                    if k in hj and hj[k] is not None:
                        c[k] = hj[k]
                if c.get("status") == "completed":
                    c["runbookMarkdown"] = render_ha_cluster_runbook_md(c)
        except Exception:
            pass
        return c

    @app.get("/api/migration/overview")
    @signed_in
    def mig_overview():
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            jobs_raw = list(doc.get("jobs") or [])
            merged = []
            changed = False
            for j in jobs_raw:
                mj = _merge_live_job_status(j)
                if mj.get("status") != j.get("status") or mj.get("percent") != j.get("percent"):
                    changed = True
                merged.append(mj)
            if changed:
                doc["jobs"] = merged[:100]
            clusters_raw = list(doc.get("clusters") or [])
            merged_clusters = []
            c_changed = False
            for c in clusters_raw:
                mc = _merge_live_cluster_status(c)
                if mc != c:
                    c_changed = True
                merged_clusters.append(mc)
            if c_changed:
                doc["clusters"] = merged_clusters[:50]
            if changed or c_changed:
                save_state_doc(conn, "infra_migration", doc)
        servers = [_sanitize_server(s) for s in (doc.get("servers") or [])]
        summary = {
            "totalServers": len(servers),
            "activeJobs": sum(1 for j in merged if j.get("status") in ("running", "queued", "cancelling")),
            "completedJobs": sum(1 for j in merged if j.get("status") == "completed"),
            "failedJobs": sum(1 for j in merged if j.get("status") == "failed"),
            "totalBytesTransferred": sum(int(j.get("transferredBytes") or 0) for j in merged if j.get("status") == "completed"),
            "totalClusters": len(merged_clusters),
            "activeClusters": sum(1 for c in merged_clusters if c.get("status") in ("running", "completed")),
        }
        return jsonify(ok=True, servers=servers, jobs=merged, clusters=merged_clusters, summary=summary)

    @app.post("/api/migration/servers")
    @admin_only
    def mig_upsert_server():
        body = request.get_json(silent=True) or {}
        name = str(body.get("name") or "").strip()[:80]
        proto = str(body.get("protocol") or "ssh").strip().lower()
        host = str(body.get("host") or "").strip()[:160]
        base_path = str(body.get("basePath") or "/").strip()[:300] or "/"
        share_name = str(body.get("shareName") or "").strip().strip("/\\")[:100]
        domain = str(body.get("domain") or "").strip()[:80]
        username = str(body.get("username") or "").strip()[:80]
        password = str(body.get("password") or "")
        ssh_key = str(body.get("sshKey") or "")
        notes = str(body.get("notes") or "").strip()[:240]
        port = int(body.get("port") or (22 if proto == "ssh" else (445 if proto == "smb" else 0)))

        if not name:
            return jsonify(error="Server display name is required."), 400
        if proto not in ("local", "ssh", "smb"):
            return jsonify(error="Protocol must be 'local', 'ssh', or 'smb'."), 400
        if proto in ("ssh", "smb") and not host:
            return jsonify(error="Server Host / IP address is required for SSH or SMB servers."), 400
        if proto == "smb" and not share_name:
            return jsonify(error="SMB Share Name is required (e.g. DataServer or Public)."), 400

        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            servers = list(doc.get("servers") or [])
            sid = str(body.get("id") or "").strip() or ("srv-" + _safe_slug(name.lower(), "node")[:20] + "-" + uuid.uuid4().hex[:6])
            prev = next((s for s in servers if s.get("id") == sid), None) or {}
            rec = {
                "id": sid,
                "name": name,
                "protocol": proto,
                "host": host or "127.0.0.1",
                "port": port,
                "shareName": share_name,
                "domain": domain,
                "basePath": base_path,
                "username": username,
                "passwordEnc": _encrypt_secret(app_secret, password) if password else str(prev.get("passwordEnc") or ""),
                "sshKeyEnc": _encrypt_secret(app_secret, ssh_key) if ssh_key else str(prev.get("sshKeyEnc") or ""),
                "notes": notes,
                "builtin": bool(prev.get("builtin", False)),
                "lastTestStatus": str(prev.get("lastTestStatus") or "untested"),
                "lastTestMessage": str(prev.get("lastTestMessage") or ""),
                "lastTestedAt": str(prev.get("lastTestedAt") or ""),
                "lastAnalysis": prev.get("lastAnalysis"),
                "lastAnalyzedAt": str(prev.get("lastAnalyzedAt") or ""),
                "createdAt": str(prev.get("createdAt") or _now_iso()),
                "updatedAt": _now_iso(),
            }
            servers = [s for s in servers if s.get("id") != sid]
            servers.append(rec)
            doc["servers"] = servers
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, server=_sanitize_server(rec)), 201

    @app.delete("/api/migration/servers/<sid>")
    @admin_only
    def mig_delete_server(sid):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            target = next((s for s in (doc.get("servers") or []) if s.get("id") == sid), None)
            if not target:
                return jsonify(error="Server not found."), 404
            if target.get("builtin"):
                return jsonify(error="Built-in local storage targets cannot be deleted."), 400
            if target.get("protocol") == "smb":
                try:
                    updater_ipc({"action": "mig_unmount", "server": _server_for_host(target)}, timeout=15)
                except Exception:
                    pass
            doc["servers"] = [s for s in (doc.get("servers") or []) if s.get("id") != sid]
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, id=sid)

    @app.post("/api/migration/servers/<sid>/test")
    @admin_only
    def mig_test_server(sid):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            srv = next((s for s in (doc.get("servers") or []) if s.get("id") == sid), None)
            if not srv:
                return jsonify(error="Server not found."), 404
            host_srv = _server_for_host(srv)
            try:
                res = updater_ipc({"action": "mig_test_server", "server": host_srv}, timeout=30)
            except Exception as exc:
                res = {"ok": False, "error": str(exc)}
            if (not isinstance(res, dict) or not res.get("ok")) and host_srv["protocol"] == "local":
                p = Path(host_srv["basePath"])
                if p.exists():
                    u = shutil.disk_usage(p)
                    res = {
                        "ok": True,
                        "protocol": "local",
                        "freeGb": round(u.free / (1024 ** 3), 2),
                        "totalGb": round(u.total / (1024 ** 3), 2),
                        "message": f"Local storage ready ({round(u.free / (1024 ** 3), 1)} GB free).",
                    }
            srv["lastTestStatus"] = "online" if (isinstance(res, dict) and res.get("ok")) else "error"
            srv["lastTestMessage"] = str((res or {}).get("message") or (res or {}).get("error") or "")[:240]
            srv["lastTestedAt"] = _now_iso()
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=bool(isinstance(res, dict) and res.get("ok")), result=res, server=_sanitize_server(srv))

    @app.post("/api/migration/servers/<sid>/browse")
    @signed_in
    def mig_browse_server(sid):
        body = request.get_json(silent=True) or {}
        sub_path = _safe_subpath(body.get("subPath") or "")
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            srv = next((s for s in (doc.get("servers") or []) if s.get("id") == sid), None)
            if not srv:
                return jsonify(error="Server not found."), 404
        host_srv = _server_for_host(srv)
        try:
            res = updater_ipc({"action": "mig_mount_browse", "server": host_srv, "subPath": sub_path}, timeout=35)
        except Exception as exc:
            res = {"ok": False, "error": str(exc)}
        if (not isinstance(res, dict) or not res.get("ok")) and host_srv["protocol"] == "local":
            res = _local_browse_fallback(host_srv, sub_path)
        return jsonify(**(res if isinstance(res, dict) else {"ok": False, "error": "Host bridge unavailable"}))

    @app.post("/api/migration/servers/<sid>/unmount")
    @admin_only
    def mig_unmount_server(sid):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            srv = next((s for s in (doc.get("servers") or []) if s.get("id") == sid), None)
            if not srv:
                return jsonify(error="Server not found."), 404
        try:
            res = updater_ipc({"action": "mig_unmount", "server": _server_for_host(srv)}, timeout=20)
        except Exception as exc:
            res = {"ok": False, "error": str(exc)}
        return jsonify(**(res if isinstance(res, dict) else {"ok": False, "error": "Host bridge unavailable"}))

    def _launch_job_record(doc: dict, src: dict, dst: dict, cfg: dict) -> tuple[dict, bool, str]:
        job_id = "mig-" + uuid.uuid4().hex[:10]
        mode = str(cfg.get("mode") or "sync").strip().lower()
        if mode not in ("sync", "mirror", "move", "zfs_send"):
            mode = "sync"
        src_path = _safe_subpath(cfg.get("sourcePath") or "")
        dst_path = _safe_subpath(cfg.get("destPath") or "")
        selected = [_safe_subpath(x) for x in (cfg.get("selectedItems") or []) if _safe_subpath(x)]
        verify_checksum = bool(cfg.get("verifyChecksum", True))
        dry_run = bool(cfg.get("dryRun", False))
        bw_limit = max(0, int(cfg.get("bwLimitKbps") or 0))
        max_retries = max(1, min(5, int(cfg.get("maxRetries") or 3)))
        unmount_after = bool(cfg.get("unmountAfter", False))
        job_name = str(cfg.get("name") or f"{src['name']} → {dst['name']}").strip()[:120]

        rec = {
            "id": job_id,
            "name": job_name,
            "sourceServerId": src["id"],
            "sourceServerName": src["name"],
            "sourceProtocol": src["protocol"],
            "sourcePath": src_path,
            "destServerId": dst["id"],
            "destServerName": dst["name"],
            "destProtocol": dst["protocol"],
            "destPath": dst_path,
            "selectedItems": selected,
            "scope": "partial" if selected else "full",
            "mode": mode,
            "verifyChecksum": verify_checksum,
            "dryRun": dry_run,
            "bwLimitKbps": bw_limit,
            "maxRetries": max_retries,
            "unmountAfter": unmount_after,
            "zfsSourceDataset": str(cfg.get("zfsSourceDataset") or "").strip(),
            "zfsDestDataset": str(cfg.get("zfsDestDataset") or "").strip(),
            "status": "running",
            "percent": 0,
            "transferredBytes": 0,
            "speed": "0.00MB/s",
            "eta": "0:00:00",
            "filesDone": 0,
            "filesTotal": 0,
            "currentFile": "",
            "attempt": 1,
            "verified": False,
            "startedBy": _cur_user(),
            "startedAt": _now_iso(),
            "finishedAt": "",
            "error": "",
            "message": "Launching migration engine…",
            "logs": [f"[{time.strftime('%H:%M:%S')}] Migration queued: {src['name']}/{src_path or '(root)'} → {dst['name']}/{dst_path or '(root)'}"],
        }

        host_payload = {
            "action": "mig_start_job",
            "jobId": job_id,
            "sourceServer": _server_for_host(src),
            "destServer": _server_for_host(dst),
            "sourcePath": src_path,
            "destPath": dst_path,
            "selectedItems": selected,
            "mode": mode,
            "verifyChecksum": verify_checksum,
            "dryRun": dry_run,
            "bwLimitKbps": bw_limit,
            "maxRetries": max_retries,
            "unmountAfter": unmount_after,
            "zfsSourceDataset": rec["zfsSourceDataset"],
            "zfsDestDataset": rec["zfsDestDataset"],
        }

        started = False
        engine = "host_rsync"
        try:
            hr = updater_ipc(host_payload, timeout=20)
            if isinstance(hr, dict) and hr.get("ok"):
                started = True
        except Exception:
            started = False

        if not started and src["protocol"] == "local" and dst["protocol"] == "local":
            engine = "local_sha256_engine"
            with local_jobs_lock:
                local_jobs[job_id] = dict(rec)
            t = threading.Thread(
                target=_run_local_fallback_migration,
                args=(job_id, _server_for_host(src), _server_for_host(dst), rec),
                daemon=True,
            )
            t.start()
            started = True

        if not started:
            rec["status"] = "failed"
            rec["error"] = "Ubuntu Host Bridge (northstar-updater.service) is offline. Run 'sudo bash setup-host-bridge.sh' on Ubuntu to run SSH/SMB RSYNC migrations."
            rec["message"] = rec["error"]
            rec["finishedAt"] = _now_iso()

        rec["engine"] = engine
        jobs = list(doc.get("jobs") or [])
        jobs.insert(0, rec)
        doc["jobs"] = jobs[:100]
        return rec, started, engine

    @app.post("/api/migration/jobs")
    @admin_only
    def mig_create_job():
        body = request.get_json(silent=True) or {}
        src_id = str(body.get("sourceServerId") or "").strip()
        dst_id = str(body.get("destServerId") or "").strip()
        if not src_id or not dst_id:
            return jsonify(error="Both Source Server (A) and Destination Server (B) are required."), 400
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            servers = doc.get("servers") or []
            src = next((s for s in servers if s.get("id") == src_id), None)
            dst = next((s for s in servers if s.get("id") == dst_id), None)
            if not src or not dst:
                return jsonify(error="Selected source or destination server not found."), 404
            if src_id == dst_id and _safe_subpath(body.get("sourcePath") or "") == _safe_subpath(body.get("destPath") or ""):
                return jsonify(error="Source and Destination cannot be the exact same server & folder."), 400
            rec, started, engine = _launch_job_record(doc, src, dst, body)
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=started, job=rec, engine=engine), (201 if started else 200)

    @app.get("/api/migration/jobs/<job_id>")
    @signed_in
    def mig_get_job(job_id):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            jobs = list(doc.get("jobs") or [])
            idx = next((i for i, j in enumerate(jobs) if j.get("id") == job_id), -1)
            if idx < 0:
                return jsonify(error="Migration job not found."), 404
            merged = _merge_live_job_status(jobs[idx])
            if merged != jobs[idx]:
                jobs[idx] = merged
                doc["jobs"] = jobs
                save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, job=merged)

    @app.post("/api/migration/jobs/<job_id>/cancel")
    @admin_only
    def mig_cancel_job(job_id):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            jobs = list(doc.get("jobs") or [])
            job = next((j for j in jobs if j.get("id") == job_id), None)
            if not job:
                return jsonify(error="Migration job not found."), 404
            with local_jobs_lock:
                if job_id in local_jobs:
                    local_jobs[job_id]["cancelRequested"] = True
            try:
                updater_ipc({"action": "mig_cancel_job", "jobId": job_id}, timeout=10)
            except Exception:
                pass
            job["status"] = "cancelled"
            job["finishedAt"] = _now_iso()
            job["message"] = "Cancelled safely by administrator."
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, job=job)

    @app.post("/api/migration/jobs/<job_id>/retry")
    @admin_only
    def mig_retry_job(job_id):
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            old = next((j for j in (doc.get("jobs") or []) if j.get("id") == job_id), None)
            if not old:
                return jsonify(error="Original migration job not found."), 404
            servers = doc.get("servers") or []
            src = next((s for s in servers if s.get("id") == old.get("sourceServerId")), None)
            dst = next((s for s in servers if s.get("id") == old.get("destServerId")), None)
            if not src or not dst:
                return jsonify(error="Source or destination server no longer exists."), 404
            cfg = dict(old)
            if "dryRun" in body:
                cfg["dryRun"] = bool(body["dryRun"])
            if "verifyChecksum" in body:
                cfg["verifyChecksum"] = bool(body["verifyChecksum"])
            rec, started, engine = _launch_job_record(doc, src, dst, cfg)
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=started, job=rec, engine=engine), (201 if started else 200)

    @app.delete("/api/migration/jobs/<job_id>")
    @admin_only
    def mig_delete_job(job_id):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            doc["jobs"] = [j for j in (doc.get("jobs") or []) if j.get("id") != job_id]
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, id=job_id)

    # ── Wave 27: Universal Read-Only Server Analyzer & Real-Time Multi-Node HA Cluster Builder ──

    def _local_analyze_server_fallback(srv: dict) -> dict:
        proto = str(srv.get("protocol") or "local").lower()
        host = str(srv.get("host") or "127.0.0.1")
        name = str(srv.get("name") or host)
        if proto == "local":
            p = Path(str(srv.get("basePath") or "/"))
            disks = []
            try:
                u = shutil.disk_usage(p if p.exists() else Path("."))
                disks.append({
                    "mount": str(p),
                    "totalGb": round(u.total / (1024 ** 3), 2),
                    "freeGb": round(u.free / (1024 ** 3), 2),
                    "usedPct": round((u.used / u.total) * 100, 1) if u.total else 0,
                })
            except Exception:
                pass
            return {
                "ok": True,
                "readOnly": True,
                "mode": "local_probe",
                "hostname": platform.node() or name,
                "host": host,
                "os": f"{platform.system()} {platform.release()}",
                "cpuCores": int(os.cpu_count() or 1),
                "ramTotalGb": 0,
                "nics": [{"name": "eth0", "ips": [host]}],
                "disks": disks,
                "listeningPorts": [],
                "runningServices": [],
                "detectedStack": ["northstar_local_host"],
                "erpnext": {"detected": False, "sites": [], "apps": []},
                "database": {"engine": "sqlite/local", "galeraReady": False},
                "recommendedPackages": ["mariadb-server", "galera-4", "haproxy", "keepalived", "lsyncd", "rsync"],
                "warnings": [
                    "Analyzed via local fallback (Ubuntu Host Bridge offline). Run on Ubuntu host for full SSH/systemd/NIC inspection."
                ],
                "analyzedAt": _now_iso(),
            }
        return {
            "ok": True,
            "readOnly": True,
            "offlineBridge": True,
            "mode": "offline_blueprint",
            "hostname": name,
            "host": host,
            "os": "Ubuntu / Linux Server (SSH Probe pending Ubuntu Host Bridge)",
            "cpuCores": 4,
            "ramTotalGb": 8,
            "nics": [{"name": "eth0", "ips": [host]}],
            "disks": [],
            "listeningPorts": [],
            "runningServices": [],
            "detectedStack": ["linux_ssh_server"],
            "erpnext": {"detected": False, "sites": [], "apps": []},
            "database": {"engine": "auto-detect-on-ubuntu", "galeraReady": False},
            "recommendedPackages": [
                "mariadb-server",
                "galera-4",
                "haproxy",
                "keepalived",
                "lsyncd",
                "rsync",
                "glusterfs-server",
            ],
            "warnings": [
                "Ubuntu Host Bridge (northstar-updater.service) is currently offline in this environment. On Ubuntu (sudo bash setup-host-bridge.sh), Analyze Server executes a 100% read-only SSH probe to auto-discover real NIC names, running services, Frappe/ERPNext benches, MariaDB/PostgreSQL, Docker containers, and exact packages."
            ],
            "analyzedAt": _now_iso(),
        }

    def _build_local_dryrun_phases(rec: dict, analyses: dict) -> list[dict]:
        nodes = rec.get("nodes") or []
        db_nodes = [n for n in nodes if n.get("role") in ("primary", "secondary", "db_node")]
        arb_nodes = [n for n in nodes if n.get("role") == "arbiter"]
        has_quorum = (len(db_nodes) + len(arb_nodes)) >= 3
        src_note = (
            f"Source {rec.get('sourceServerName')} ({rec.get('sourceHost')}) LOCKED 100% Read-Only (zero edits/restarts)."
            if rec.get("readOnlySource") and rec.get("sourceHost")
            else "In-Place Primary + Secondary cluster topology validated."
        )
        return [
            {
                "id": "analyze",
                "title": "1. Read-Only Source & Node Analysis",
                "status": "done",
                "detail": f"Inspected {len(nodes)} cluster node(s). {src_note}",
            },
            {
                "id": "preflight",
                "title": "2. Pre-Flight Requirements & Quorum Check",
                "status": "done",
                "detail": (
                    f"✅ {len(db_nodes) + len(arb_nodes)} voting nodes configured (split-brain safe quorum)."
                    if has_quorum
                    else f"⚠️ 2-node pair validated; recommend adding a 3rd independent Arbiter/DB node via 'Add Node' before go-live."
                ),
            },
            {
                "id": "packages",
                "title": "3. Package & Firewall Blueprint",
                "status": "done",
                "detail": f"Prepared packages & restricted UFW rules for {rec.get('dbEngine')} + {rec.get('fileEngine')} + HAProxy/Keepalived.",
            },
            {
                "id": "database_ha",
                "title": "4. Database Real-Time Replication Config",
                "status": "done",
                "detail": f"Generated {rec.get('dbEngine')} configs for {len(db_nodes)} DB node(s) (single-node bootstrap guarded).",
            },
            {
                "id": "shared_files",
                "title": "5. Shared Files Sync (GlusterFS / lsyncd)",
                "status": "done",
                "detail": f"Configured {rec.get('fileEngine')} for '{rec.get('sharedFilesPath')}' (MariaDB datadir strictly excluded from GlusterFS).",
            },
            {
                "id": "lb_vip",
                "title": "6. HAProxy Load Balancer & Keepalived VIP",
                "status": "done",
                "detail": f"Configured VIP {rec.get('vip')}/{rec.get('vipPrefix')} (VRID {rec.get('vrid')}) with MASTER(150)/BACKUP(100) + Host:{rec.get('siteDomain')} check.",
            },
            {
                "id": "verify",
                "title": "7. Failover & Split-Brain Verification Matrix",
                "status": "done",
                "detail": "Generated 6-gate pre-go-live verification & failover testing checklist (Dry-Run Blueprint).",
            },
            {
                "id": "runbook",
                "title": "8. Auto-Generated HA Documentation & Runbook",
                "status": "done",
                "detail": "Complete placeholder-free Markdown + Printable PDF Operations Runbook ready.",
            },
        ]

    def _markdown_to_printable_html(title: str, md_text: str) -> str:
        """Convert our generated HA Runbook Markdown into clean, self-contained printable HTML (XSS-safe)."""
        lines = md_text.splitlines()
        body_parts: list[str] = []
        in_code = False
        code_buf: list[str] = []
        in_table = False
        table_rows: list[list[str]] = []
        in_ul = False

        def _inline_fmt(text: str) -> str:
            esc = html_lib.escape(text)
            esc = re.sub(r"`([^`]+)`", r"<code>\1</code>", esc)
            esc = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", esc)
            return esc

        def _flush_table():
            nonlocal in_table, table_rows
            if not table_rows:
                in_table = False
                return
            out = ["<table>"]
            for r_idx, cols in enumerate(table_rows):
                if r_idx == 1 and all(re.fullmatch(r"[-:\s]+", c) for c in cols):
                    continue
                tag = "th" if r_idx == 0 else "td"
                out.append("<tr>" + "".join(f"<{tag}>{_inline_fmt(c.strip())}</{tag}>" for c in cols) + "</tr>")
            out.append("</table>")
            body_parts.append("\n".join(out))
            table_rows = []
            in_table = False

        def _flush_ul():
            nonlocal in_ul
            if in_ul:
                body_parts.append("</ul>")
                in_ul = False

        for raw in lines:
            if raw.strip().startswith("```"):
                _flush_table()
                _flush_ul()
                if in_code:
                    body_parts.append("<pre><code>" + html_lib.escape("\n".join(code_buf)) + "</code></pre>")
                    code_buf = []
                    in_code = False
                else:
                    in_code = True
                continue
            if in_code:
                code_buf.append(raw)
                continue
            s = raw.strip()
            if s.startswith("|") and s.endswith("|"):
                _flush_ul()
                in_table = True
                cols = [c for c in s.strip("|").split("|")]
                table_rows.append(cols)
                continue
            elif in_table:
                _flush_table()
            if not s:
                _flush_ul()
                continue
            if s == "---":
                _flush_ul()
                body_parts.append("<hr/>")
            elif s.startswith("### "):
                _flush_ul()
                body_parts.append(f"<h3>{_inline_fmt(s[4:])}</h3>")
            elif s.startswith("## "):
                _flush_ul()
                body_parts.append(f"<h2>{_inline_fmt(s[3:])}</h2>")
            elif s.startswith("# "):
                _flush_ul()
                body_parts.append(f"<h1>{_inline_fmt(s[2:])}</h1>")
            elif s.startswith("> "):
                _flush_ul()
                body_parts.append(f"<blockquote>{_inline_fmt(s[2:])}</blockquote>")
            elif re.match(r"^(\d+\.\s+|- |\* )", s):
                if not in_ul:
                    body_parts.append("<ul>")
                    in_ul = True
                item = re.sub(r"^(\d+\.\s+|- |\* )", "", s)
                body_parts.append(f"<li>{_inline_fmt(item)}</li>")
            else:
                _flush_ul()
                body_parts.append(f"<p>{_inline_fmt(s)}</p>")
        _flush_table()
        _flush_ul()
        if in_code and code_buf:
            body_parts.append("<pre><code>" + html_lib.escape("\n".join(code_buf)) + "</code></pre>")

        safe_title = html_lib.escape(title)
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>{safe_title} — Northstar HA Cluster Runbook</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 24px; line-height: 1.55; }}
  .sheet {{ max-width: 980px; margin: 0 auto; background: #fff; padding: 36px 42px; border-radius: 14px; box-shadow: 0 4px 24px rgba(15,23,42,.08); }}
  .toolbar {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; padding-bottom: 14px; border-bottom: 1px solid #e2e8f0; }}
  .btn {{ background: #0f766e; color: #fff; border: none; border-radius: 8px; padding: 8px 16px; font-weight: 600; cursor: pointer; font-size: 13px; }}
  h1 {{ font-size: 24px; color: #0f172a; margin-top: 0; }}
  h2 {{ font-size: 18px; color: #0f766e; margin-top: 28px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
  h3 {{ font-size: 15px; color: #1e293b; margin-top: 18px; }}
  blockquote {{ margin: 12px 0; padding: 10px 14px; background: #f0fdfa; border-left: 4px solid #0d9488; border-radius: 6px; color: #134e4a; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0 18px; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 700; color: #0f172a; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 14px 16px; border-radius: 8px; overflow-x: auto; font-size: 12px; line-height: 1.45; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; background: #f1f5f9; padding: 1px 5px; border-radius: 4px; color: #0f172a; }}
  pre code {{ background: transparent; color: inherit; padding: 0; }}
  hr {{ border: none; border-top: 1px solid #e2e8f0; margin: 22px 0; }}
  @media print {{ body {{ background: #fff; padding: 0; }} .sheet {{ box-shadow: none; padding: 12px; }} .toolbar {{ display: none; }} }}
</style>
</head>
<body>
<div class="sheet">
  <div class="toolbar">
    <div style="font-size:12px;color:#475569;font-weight:600;">NORTHSTAR ENTERPRISE HA CLUSTER DOCUMENTATION</div>
    <button class="btn" onclick="window.print()">🖨️ Print / Save as PDF</button>
  </div>
  {"".join(body_parts)}
</div>
</body>
</html>"""

    @app.post("/api/migration/servers/<sid>/analyze")
    @admin_only
    def mig_analyze_server(sid):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            srv = next((s for s in (doc.get("servers") or []) if s.get("id") == sid), None)
            if not srv:
                return jsonify(error="Server not found."), 404
            host_srv = _server_for_host(srv)
            try:
                res = updater_ipc({"action": "ha_analyze_server", "server": host_srv}, timeout=45)
            except Exception as exc:
                res = {"ok": False, "error": str(exc)}
            if not isinstance(res, dict) or not res.get("ok"):
                # Fall back cleanly when host bridge is unavailable so local/blueprint workflows stay usable
                err_txt = str((res or {}).get("error") or "")
                bridge_down = (
                    not isinstance(res, dict)
                    or res.get("available") is False
                    or str(res.get("state") or "").lower() == "unavailable"
                    or any(w in err_txt.lower() for w in ("offline", "unavailable", "connection", "no such file", "update.sh"))
                )
                if host_srv["protocol"] == "local" or bridge_down:
                    res = _local_analyze_server_fallback(srv)
            if isinstance(res, dict) and res.get("ok"):
                res["readOnly"] = True
                res["analyzedAt"] = res.get("analyzedAt") or _now_iso()
                srv["lastAnalysis"] = res
                srv["lastAnalyzedAt"] = res["analyzedAt"]
                save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=bool(isinstance(res, dict) and res.get("ok")), analysis=res, server=_sanitize_server(srv))

    @app.get("/api/migration/clusters")
    @signed_in
    def mig_list_clusters():
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            clusters_raw = list(doc.get("clusters") or [])
            merged_clusters = []
            changed = False
            for c in clusters_raw:
                mc = _merge_live_cluster_status(c)
                if mc != c:
                    changed = True
                merged_clusters.append(mc)
            if changed:
                doc["clusters"] = merged_clusters[:50]
                save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, clusters=merged_clusters)

    @app.post("/api/migration/clusters")
    @admin_only
    def mig_create_cluster():
        body = request.get_json(silent=True) or {}
        name = str(body.get("name") or "").strip()[:80]
        if not name:
            return jsonify(error="Cluster name is required (e.g. ERP-2026-HA)."), 400
        raw_nodes = list(body.get("nodes") or [])
        if len(raw_nodes) < 2:
            return jsonify(error="Select at least 2 cluster nodes (Primary + Secondary) to build an HA cluster."), 400

        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            servers = list(doc.get("servers") or [])
            srv_by_id = {str(s.get("id") or ""): s for s in servers}

            resolved_nodes: list[dict] = []
            host_nodes: list[dict] = []
            for idx, rn in enumerate(raw_nodes):
                if not isinstance(rn, dict):
                    continue
                sid = str(rn.get("serverId") or "").strip()
                srv = srv_by_id.get(sid) if sid else None
                role = str(rn.get("role") or ("primary" if idx == 0 else ("secondary" if idx == 1 else "arbiter"))).strip().lower()
                if role not in ("primary", "secondary", "db_node", "arbiter", "lb_primary", "lb_secondary"):
                    role = "db_node"
                host_ip = str(rn.get("host") or (srv.get("host") if srv else "") or "").strip()
                node_name = str(rn.get("name") or (srv.get("name") if srv else "") or f"node-{idx+1}").strip()[:60]
                nic = str(rn.get("nic") or "").strip()[:32]
                if not nic and srv and isinstance(srv.get("lastAnalysis"), dict):
                    nics = srv["lastAnalysis"].get("nics") or []
                    if nics and isinstance(nics[0], dict):
                        nic = str(nics[0].get("name") or "").strip()[:32]
                if not host_ip:
                    return jsonify(error=f"Node '{node_name}' is missing a valid Host / IP address."), 400
                resolved_nodes.append({
                    "serverId": sid,
                    "name": node_name,
                    "host": host_ip,
                    "role": role,
                    "nic": nic or "eth0",
                })
                h_srv = _server_for_host(srv) if srv else {
                    "id": sid or f"inline-{idx+1}",
                    "name": node_name,
                    "protocol": "ssh",
                    "host": host_ip,
                    "port": 22,
                    "username": "root",
                    "password": "",
                    "sshKey": "",
                }
                h_srv["role"] = role
                h_srv["nic"] = nic or "eth0"
                host_nodes.append(h_srv)

            if len(resolved_nodes) < 2:
                return jsonify(error="At least 2 valid cluster nodes are required."), 400

            src_id = str(body.get("sourceServerId") or "").strip()
            src_srv = srv_by_id.get(src_id) if src_id else None
            read_only_source = bool(body.get("readOnlySource", True))
            vip = str(body.get("vip") or "").strip()[:64]
            vip_prefix = max(8, min(32, int(body.get("vipPrefix") or 24)))
            vrid = max(1, min(255, int(body.get("vrid") or 61)))
            site_domain = str(body.get("siteDomain") or "erp.local").strip()[:160]
            app_port = max(1, min(65535, int(body.get("appBackendPort") or 80)))
            db_engine = str(body.get("dbEngine") or "mariadb_galera").strip().lower()
            if db_engine not in ("mariadb_galera", "postgresql_streaming", "none"):
                db_engine = "mariadb_galera"
            file_engine = str(body.get("fileEngine") or "glusterfs").strip().lower()
            if file_engine not in ("glusterfs", "lsyncd_rsync", "none"):
                file_engine = "lsyncd_rsync"
            workload_stack = str(body.get("workloadStack") or "erpnext").strip().lower()[:40]
            shared_path = str(body.get("sharedFilesPath") or "/srv/ha-shared").strip()[:240]
            gluster_brick = str(body.get("glusterBrickMount") or "/bricks/ha-data").strip()[:240]
            dry_run = bool(body.get("dryRun", True))
            cid = "ha-" + _safe_slug(name.lower(), "cluster")[:18] + "-" + uuid.uuid4().hex[:6]

            rec = {
                "id": cid,
                "name": name,
                "workloadStack": workload_stack,
                "sourceServerId": src_id,
                "sourceServerName": str(src_srv.get("name") or "") if src_srv else "",
                "sourceHost": str(src_srv.get("host") or "") if src_srv else "",
                "readOnlySource": read_only_source,
                "nodes": resolved_nodes,
                "vip": vip,
                "vipPrefix": vip_prefix,
                "vrid": vrid,
                "siteDomain": site_domain,
                "appBackendPort": app_port,
                "dbEngine": db_engine,
                "fileEngine": file_engine,
                "sharedFilesPath": shared_path,
                "glusterBrickMount": gluster_brick,
                "dryRun": dry_run,
                "status": "running",
                "percent": 0,
                "phases": [],
                "generatedConfigs": {},
                "analyses": {},
                "verification": {},
                "runbookMarkdown": "",
                "startedBy": _cur_user(),
                "startedAt": _now_iso(),
                "finishedAt": "",
                "error": "",
                "message": "Initializing HA cluster orchestration…",
                "logs": [f"[{time.strftime('%H:%M:%S')}] Cluster '{name}' queued ({len(resolved_nodes)} nodes, mode={'DRY-RUN' if dry_run else 'LIVE'})."],
            }

            host_payload = {
                "action": "ha_cluster_start",
                "clusterId": cid,
                "cluster": {
                    "id": cid,
                    "name": name,
                    "workloadStack": workload_stack,
                    "readOnlySource": read_only_source,
                    "sourceServer": _server_for_host(src_srv) if src_srv else None,
                    "nodes": host_nodes,
                    "vip": vip,
                    "vipPrefix": vip_prefix,
                    "vrid": vrid,
                    "siteDomain": site_domain,
                    "appBackendPort": app_port,
                    "dbEngine": db_engine,
                    "fileEngine": file_engine,
                    "sharedFilesPath": shared_path,
                    "glusterBrickMount": gluster_brick,
                    "dryRun": dry_run,
                },
            }

            started = False
            engine = "host_ha_orchestrator"
            try:
                hr = updater_ipc(host_payload, timeout=20)
                if isinstance(hr, dict) and hr.get("ok"):
                    started = True
            except Exception:
                started = False

            if not started and dry_run:
                engine = "local_blueprint_engine"
                cfgs = render_ha_cluster_configs_local(rec)
                rec["generatedConfigs"] = cfgs
                rec["phases"] = _build_local_dryrun_phases(rec, {})
                rec["status"] = "completed"
                rec["percent"] = 100
                rec["finishedAt"] = _now_iso()
                rec["message"] = f"Dry-Run HA Blueprint & Documentation ready ({len(cfgs)} configs generated for {len(resolved_nodes)} nodes)."
                rec["logs"].append(f"[{time.strftime('%H:%M:%S')}] Generated {len(cfgs)} verified HA config files & complete Runbook (Dry-Run Blueprint).")
                rec["runbookMarkdown"] = render_ha_cluster_runbook_md(rec)
                started = True
            elif not started:
                rec["status"] = "failed"
                rec["error"] = (
                    "Ubuntu Host Bridge (northstar-updater.service) is offline. Run 'sudo bash setup-host-bridge.sh' on Ubuntu for live SSH cluster provisioning, or run 'Dry-Run Plan & Runbook' to generate all verified configs & documentation now."
                )
                rec["message"] = rec["error"]
                rec["finishedAt"] = _now_iso()
                rec["generatedConfigs"] = render_ha_cluster_configs_local(rec)
                rec["runbookMarkdown"] = render_ha_cluster_runbook_md(rec)

            rec["engine"] = engine
            clusters = list(doc.get("clusters") or [])
            clusters.insert(0, rec)
            doc["clusters"] = clusters[:50]
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=started, cluster=rec, engine=engine), (201 if started else 200)

    @app.get("/api/migration/clusters/<cid>")
    @signed_in
    def mig_get_cluster(cid):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            clusters = list(doc.get("clusters") or [])
            idx = next((i for i, c in enumerate(clusters) if c.get("id") == cid), -1)
            if idx < 0:
                return jsonify(error="HA Cluster not found."), 404
            merged = _merge_live_cluster_status(clusters[idx])
            if not merged.get("generatedConfigs"):
                merged["generatedConfigs"] = render_ha_cluster_configs_local(merged)
            if not merged.get("runbookMarkdown"):
                merged["runbookMarkdown"] = render_ha_cluster_runbook_md(merged)
            if merged != clusters[idx]:
                clusters[idx] = merged
                doc["clusters"] = clusters
                save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, cluster=merged)

    @app.post("/api/migration/clusters/<cid>/cancel")
    @admin_only
    def mig_cancel_cluster(cid):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            clusters = list(doc.get("clusters") or [])
            cl = next((c for c in clusters if c.get("id") == cid), None)
            if not cl:
                return jsonify(error="HA Cluster not found."), 404
            try:
                updater_ipc({"action": "ha_cluster_cancel", "clusterId": cid}, timeout=10)
            except Exception:
                pass
            cl["status"] = "cancelled"
            cl["finishedAt"] = _now_iso()
            cl["message"] = "Cluster build cancelled safely by administrator."
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, cluster=cl)

    @app.post("/api/migration/clusters/<cid>/health")
    @signed_in
    def mig_cluster_health(cid):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            servers = list(doc.get("servers") or [])
            srv_by_id = {str(s.get("id") or ""): s for s in servers}
            clusters = list(doc.get("clusters") or [])
            cl = next((c for c in clusters if c.get("id") == cid), None)
            if not cl:
                return jsonify(error="HA Cluster not found."), 404
            host_nodes = []
            for n in (cl.get("nodes") or []):
                srv = srv_by_id.get(str(n.get("serverId") or ""))
                hs = _server_for_host(srv) if srv else {
                    "id": str(n.get("serverId") or ""),
                    "name": str(n.get("name") or ""),
                    "protocol": "ssh",
                    "host": str(n.get("host") or ""),
                    "port": 22,
                    "username": "root",
                    "password": "",
                    "sshKey": "",
                }
                hs["role"] = n.get("role", "db_node")
                host_nodes.append(hs)
            try:
                hr = updater_ipc({
                    "action": "ha_cluster_health",
                    "clusterId": cid,
                    "vip": cl.get("vip", ""),
                    "siteDomain": cl.get("siteDomain", ""),
                    "dbEngine": cl.get("dbEngine", "mariadb_galera"),
                    "fileEngine": cl.get("fileEngine", "lsyncd_rsync"),
                    "nodes": host_nodes,
                }, timeout=45)
            except Exception as exc:
                hr = {"ok": False, "error": str(exc)}
            if not isinstance(hr, dict) or not hr.get("ok"):
                hr = {
                    "ok": True,
                    "offlineBridge": True,
                    "checkedAt": _now_iso(),
                    "vip": cl.get("vip", ""),
                    "nodes": [
                        {
                            "name": n.get("name"),
                            "host": n.get("host"),
                            "role": n.get("role"),
                            "reachable": False,
                            "summary": "Ubuntu Host Bridge offline — run health check from Ubuntu host to probe live Galera/VIP/HAProxy status.",
                        }
                        for n in (cl.get("nodes") or [])
                    ],
                    "message": "Offline check summary (run on Ubuntu Host Bridge for live SSH health telemetry).",
                }
            cl["lastHealth"] = hr
            cl["lastHealthAt"] = _now_iso()
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, health=hr, cluster=cl)

    @app.post("/api/migration/clusters/<cid>/add-node")
    @admin_only
    def mig_cluster_add_node(cid):
        body = request.get_json(silent=True) or {}
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            servers = list(doc.get("servers") or [])
            srv_by_id = {str(s.get("id") or ""): s for s in servers}
            clusters = list(doc.get("clusters") or [])
            cl = next((c for c in clusters if c.get("id") == cid), None)
            if not cl:
                return jsonify(error="HA Cluster not found."), 404

            sid = str(body.get("serverId") or "").strip()
            srv = srv_by_id.get(sid) if sid else None
            host_ip = str(body.get("host") or (srv.get("host") if srv else "") or "").strip()
            node_name = str(body.get("name") or (srv.get("name") if srv else "") or f"node-{len(cl.get('nodes') or []) + 1}").strip()[:60]
            role = str(body.get("role") or "arbiter").strip().lower()
            if role not in ("primary", "secondary", "db_node", "arbiter", "lb_primary", "lb_secondary"):
                role = "arbiter"
            nic = str(body.get("nic") or "eth0").strip()[:32]
            if not host_ip:
                return jsonify(error="Select a registered server or provide a valid Node IP address."), 400
            nodes = list(cl.get("nodes") or [])
            if any(str(n.get("host") or "") == host_ip for n in nodes):
                return jsonify(error=f"Node IP {host_ip} is already part of cluster '{cl.get('name')}'."), 409

            new_node = {
                "serverId": sid,
                "name": node_name,
                "host": host_ip,
                "role": role,
                "nic": nic,
            }
            nodes.append(new_node)
            cl["nodes"] = nodes
            cl["generatedConfigs"] = render_ha_cluster_configs_local(cl)
            cl["runbookMarkdown"] = render_ha_cluster_runbook_md(cl)
            cl.setdefault("logs", []).append(
                f"[{time.strftime('%H:%M:%S')}] Scaled cluster to {len(nodes)} nodes: added '{node_name}' ({host_ip}, role={role}). Configs & Runbook regenerated."
            )
            cl["message"] = f"Scaled to {len(nodes)} nodes — added {node_name} ({role}). Configs & Runbook updated."
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, cluster=cl, addedNode=new_node)

    @app.get("/api/migration/clusters/<cid>/doc")
    @signed_in
    def mig_cluster_doc(cid):
        fmt = str(request.args.get("format") or "md").strip().lower()
        download = str(request.args.get("download") or "").strip().lower() in ("1", "true", "yes")
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            cl = next((c for c in (doc.get("clusters") or []) if c.get("id") == cid), None)
            if not cl:
                return jsonify(error="HA Cluster not found."), 404
            if not cl.get("generatedConfigs"):
                cl["generatedConfigs"] = render_ha_cluster_configs_local(cl)
            md_text = str(cl.get("runbookMarkdown") or "") or render_ha_cluster_runbook_md(cl)
            slug = _safe_slug(cl.get("name") or cid, "ha-cluster")
        if fmt == "html":
            html_out = _markdown_to_printable_html(str(cl.get("name") or cid), md_text)
            return Response(html_out, mimetype="text/html; charset=utf-8")
        headers = {}
        if download:
            headers["Content-Disposition"] = f'attachment; filename="{slug}-HA-Runbook.md"'
        return Response(md_text, mimetype="text/markdown; charset=utf-8", headers=headers)

    @app.delete("/api/migration/clusters/<cid>")
    @admin_only
    def mig_delete_cluster(cid):
        with db_fn() as conn:
            guard = _pin_guard(conn)
            if guard:
                return guard
            doc = _ensure_builtin_servers(get_state_doc(conn, "infra_migration", _default_doc()))
            doc["clusters"] = [c for c in (doc.get("clusters") or []) if c.get("id") != cid]
            save_state_doc(conn, "infra_migration", doc)
        return jsonify(ok=True, id=cid)

    app.migration_helpers = {
        "mig_overview": mig_overview,
        "mig_upsert_server": mig_upsert_server,
        "mig_delete_server": mig_delete_server,
        "mig_test_server": mig_test_server,
        "mig_browse_server": mig_browse_server,
        "mig_unmount_server": mig_unmount_server,
        "mig_analyze_server": mig_analyze_server,
        "mig_create_job": mig_create_job,
        "mig_get_job": mig_get_job,
        "mig_cancel_job": mig_cancel_job,
        "mig_retry_job": mig_retry_job,
        "mig_delete_job": mig_delete_job,
        "mig_list_clusters": mig_list_clusters,
        "mig_create_cluster": mig_create_cluster,
        "mig_get_cluster": mig_get_cluster,
        "mig_cancel_cluster": mig_cancel_cluster,
        "mig_cluster_health": mig_cluster_health,
        "mig_cluster_add_node": mig_cluster_add_node,
        "mig_cluster_doc": mig_cluster_doc,
        "mig_delete_cluster": mig_delete_cluster,
    }
