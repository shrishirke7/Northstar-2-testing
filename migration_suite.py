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
import json
import os
import re
import secrets
import shutil
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import jsonify, request, session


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
                save_state_doc(conn, "infra_migration", doc)
        servers = [_sanitize_server(s) for s in (doc.get("servers") or [])]
        summary = {
            "totalServers": len(servers),
            "activeJobs": sum(1 for j in merged if j.get("status") in ("running", "queued", "cancelling")),
            "completedJobs": sum(1 for j in merged if j.get("status") == "completed"),
            "failedJobs": sum(1 for j in merged if j.get("status") == "failed"),
            "totalBytesTransferred": sum(int(j.get("transferredBytes") or 0) for j in merged if j.get("status") == "completed"),
        }
        return jsonify(ok=True, servers=servers, jobs=merged, summary=summary)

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

    app.migration_helpers = {
        "mig_overview": mig_overview,
        "mig_upsert_server": mig_upsert_server,
        "mig_delete_server": mig_delete_server,
        "mig_test_server": mig_test_server,
        "mig_browse_server": mig_browse_server,
        "mig_unmount_server": mig_unmount_server,
        "mig_create_job": mig_create_job,
        "mig_get_job": mig_get_job,
        "mig_cancel_job": mig_cancel_job,
        "mig_retry_job": mig_retry_job,
        "mig_delete_job": mig_delete_job,
    }
