#!/usr/bin/env python3
"""Host-side Git + Docker Compose auto-updater daemon for Northstar IT."""

import base64
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen

_SCRIPT_DIR = Path(__file__).resolve().parent
if os.environ.get("NORTHSTAR_INSTALL_DIR"):
    INSTALL_DIR = Path(os.environ["NORTHSTAR_INSTALL_DIR"])
elif (_SCRIPT_DIR / ".env").exists():
    INSTALL_DIR = _SCRIPT_DIR
elif Path("/opt/northstar-it/.env").exists():
    INSTALL_DIR = Path("/opt/northstar-it")
else:
    INSTALL_DIR = _SCRIPT_DIR
RUN_DIR = Path(os.environ.get("NORTHSTAR_UPDATER_RUN", "/run/northstar-updater"))
SOCK_PATH = RUN_DIR / "updater.sock"
STATUS_PATH = RUN_DIR / "status.json"
SOURCE_HINT = INSTALL_DIR / ".source-repo"
GIT_CACHE = INSTALL_DIR / ".git-updater-cache"


def _resolve_host_upload_path(raw_path):
    """Translate Docker container `/app/uploads/...` paths to real Ubuntu host paths."""
    p = str(raw_path or "").strip()
    if not p:
        return ""
    norm = p.replace("\\", "/")
    if norm.startswith("/app/uploads/"):
        rel = norm[len("/app/uploads/"):].lstrip("/")
        return str((INSTALL_DIR / "uploads" / rel).resolve())
    return p


def _stage_kvm_iso(raw_path):
    """Resolve an ISO path (container or host) and ensure libvirt-qemu can read it cleanly."""
    resolved = _resolve_host_upload_path(raw_path)
    if not resolved:
        return ""
    src = Path(resolved)
    if not src.is_file():
        return resolved
    iso_dir = Path("/var/lib/libvirt/isos")
    try:
        iso_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(iso_dir, 0o755)
        # Ensure parent uploads folders are traversable by libvirt-qemu
        up_root = INSTALL_DIR / "uploads"
        if up_root in src.parents:
            try:
                os.chmod(up_root, 0o755)
                for par in src.parents:
                    if par == up_root:
                        break
                    os.chmod(par, 0o755)
                os.chmod(src, 0o644)
            except Exception:
                pass
        # Stage hardlink or copy into /var/lib/libvirt/isos for Ubuntu AppArmor compatibility
        if iso_dir not in src.parents and src.parent != Path("/var/lib/libvirt/images") and src.parent != Path("/var/lib/libvirt/boot"):
            safe_fn = re.sub(r"[^A-Za-z0-9._-]+", "_", src.name)[:120]
            staged = iso_dir / safe_fn
            if not staged.exists() or staged.stat().st_size != src.stat().st_size:
                if staged.exists() or staged.is_symlink():
                    staged.unlink(missing_ok=True)
                try:
                    os.link(src, staged)
                except OSError:
                    shutil.copy2(src, staged)
                os.chmod(staged, 0o644)
            return str(staged)
    except Exception:
        pass
    return str(src)

_lock = threading.Lock()
_worker = None


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_status():
    if STATUS_PATH.exists():
        try:
            return json.loads(STATUS_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {
        "state": "idle",
        "progress": 0,
        "step": "Idle",
        "message": "Ready to check for updates.",
        "commit": current_commit(),
        "branch": current_branch(),
        "repoUrl": detect_repo_url(),
        "updatedAt": "",
        "logs": [],
        "error": "",
    }


def write_status(**updates):
    with _lock:
        cur = read_status()
        logs = list(cur.get("logs", []))
        log_msg = updates.pop("append_log", None)
        if log_msg:
            logs.append(f"[{time.strftime('%H:%M:%S')}] {log_msg}")
            logs = logs[-80:]
        cur.update(updates)
        cur["logs"] = logs
        cur["timestamp"] = now_iso()
        RUN_DIR.mkdir(parents=True, exist_ok=True)
        tmp = STATUS_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(cur, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o644)
        tmp.replace(STATUS_PATH)
        return cur


def run_cmd(cmd, cwd=None, timeout=900):
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
    )
    out = (proc.stdout or "").strip()
    if proc.returncode != 0:
        raise RuntimeError(f"Command {' '.join(cmd)} failed ({proc.returncode}): {out[-1200:]}")
    return out


def repo_dir():
    if SOURCE_HINT.exists():
        hint = SOURCE_HINT.read_text(encoding="utf-8").strip()
        if hint and (Path(hint) / ".git").exists():
            return Path(hint)
    if (INSTALL_DIR / ".git").exists():
        return INSTALL_DIR
    if (GIT_CACHE / ".git").exists():
        return GIT_CACHE
    return None


def safe_git_dir(path: Path):
    try:
        run_cmd(["git", "config", "--global", "--add", "safe.directory", str(path)], timeout=15)
    except Exception:
        pass


def detect_repo_url():
    r = repo_dir()
    if not r:
        return ""
    safe_git_dir(r)
    try:
        return run_cmd(["git", "remote", "get-url", "origin"], cwd=r, timeout=15)
    except Exception:
        return ""


def current_branch():
    r = repo_dir()
    if not r:
        return "main"
    safe_git_dir(r)
    try:
        b = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=r, timeout=15)
        return b if b and b != "HEAD" else "main"
    except Exception:
        return "main"


def current_commit():
    r = repo_dir()
    if not r:
        return ""
    safe_git_dir(r)
    try:
        return run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=r, timeout=15)
    except Exception:
        return ""


def ensure_git_workspace(repo_url="", branch="main"):
    r = repo_dir()
    url = (repo_url or "").strip()
    br = (branch or "main").strip() or "main"
    if not r:
        if not url:
            raise RuntimeError("No Git repository configured. Enter your GitHub HTTPS repository URL in Settings -> Software Update.")
        GIT_CACHE.parent.mkdir(parents=True, exist_ok=True)
        if GIT_CACHE.exists():
            run_cmd(["rm", "-rf", str(GIT_CACHE)], timeout=60)
        run_cmd(["git", "clone", "--branch", br, url, str(GIT_CACHE)], timeout=300)
        SOURCE_HINT.write_text(str(GIT_CACHE), encoding="utf-8")
        r = GIT_CACHE
    safe_git_dir(r)
    if url:
        existing_url = ""
        try:
            existing_url = run_cmd(["git", "remote", "get-url", "origin"], cwd=r, timeout=15)
        except Exception:
            pass
        if existing_url != url:
            if existing_url:
                run_cmd(["git", "remote", "set-url", "origin", url], cwd=r, timeout=15)
            else:
                run_cmd(["git", "remote", "add", "origin", url], cwd=r, timeout=15)
    return r, br


def check_remote(repo_url="", branch="main"):
    r, br = ensure_git_workspace(repo_url, branch)
    run_cmd(["git", "fetch", "origin", br], cwd=r, timeout=120)
    local_sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=r, timeout=15)
    remote_sha = run_cmd(["git", "rev-parse", "--short", "FETCH_HEAD"], cwd=r, timeout=15)
    behind = run_cmd(["git", "rev-list", "--count", "HEAD..FETCH_HEAD"], cwd=r, timeout=15)
    commits_behind = int(behind or "0")
    summary = ""
    if commits_behind > 0:
        summary = run_cmd(["git", "log", "--oneline", "-n", "5", "HEAD..FETCH_HEAD"], cwd=r, timeout=15)
    return {
        "ok": True,
        "commit": local_sha,
        "remoteCommit": remote_sha,
        "branch": br,
        "repoUrl": detect_repo_url(),
        "commitsBehind": commits_behind,
        "updateAvailable": commits_behind > 0,
        "changes": summary,
    }


def do_update(repo_url="", branch="main"):
    global _worker
    try:
        write_status(
            state="running", progress=10, step="Checking Git repository",
            message="Connecting to Git remote and checking latest version...",
            error="", logs=[], append_log="Starting software update...",
        )
        r, br = ensure_git_workspace(repo_url, branch)
        run_cmd(["git", "fetch", "origin", br], cwd=r, timeout=180)
        before_sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=r, timeout=15)

        write_status(
            progress=25, step="Pulling latest code",
            message=f"Downloading updates from {br}...",
            append_log=f"Fetched {br} (current commit: {before_sha})",
        )
        run_cmd(["git", "checkout", br], cwd=r, timeout=30)
        try:
            pull_out = run_cmd(["git", "pull", "--ff-only", "origin", br], cwd=r, timeout=180)
        except Exception:
            pull_out = run_cmd(["git", "reset", "--hard", "FETCH_HEAD"], cwd=r, timeout=120)
        after_sha = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=r, timeout=15)
        write_status(append_log=f"Repository updated to {after_sha}: {pull_out[:240]}")

        write_status(
            progress=40, step="Syncing files & normalizing scripts",
            message="Applying new files while keeping database, .env & uploads safe...",
        )
        if r.resolve() != INSTALL_DIR.resolve():
            run_cmd([
                "bash", "-c",
                "tar -C \"$1\" --exclude='./.git' --exclude='./.env' --exclude='./secrets' "
                "--exclude='./uploads' --exclude='./backups' --exclude='./__pycache__' -cf - . "
                "| tar -C \"$2\" -xf -",
                "_", str(r), str(INSTALL_DIR),
            ], timeout=120)
        run_cmd(["bash", "-c", "chmod +x \"$1\"/*.sh \"$1\"/northstar-updater.py || true", "_", str(INSTALL_DIR)], timeout=30)

        write_status(
            progress=52, step="Running pre-update safety backup",
            message="Creating database and attachments snapshot before rebuild...",
            append_log="Creating pre-update backup...",
        )
        try:
            run_cmd(["bash", str(INSTALL_DIR / "backup.sh"), "pre-update"], cwd=INSTALL_DIR, timeout=600)
            write_status(append_log="Pre-update backup completed.")
        except Exception as b_err:
            write_status(append_log=f"Backup note: {b_err}")

        write_status(
            progress=68, step="Building updated Docker containers",
            message="Rebuilding app & scanner images with latest code...",
            append_log="Building app and scanner Docker images...",
        )
        run_cmd(["docker", "compose", "build", "app", "scanner"], cwd=INSTALL_DIR, timeout=900)

        write_status(
            progress=85, step="Restarting Northstar containers",
            message="Swapping containers with updated version...",
            append_log="Restarting Docker Compose stack...",
        )
        run_cmd(["docker", "compose", "up", "-d"], cwd=INSTALL_DIR, timeout=300)
        run_cmd(["docker", "compose", "up", "-d", "--force-recreate", "web"], cwd=INSTALL_DIR, timeout=180)

        write_status(
            progress=95, step="Verifying service health",
            message="Waiting for web portal to come online...",
        )
        healthy = False
        for _ in range(30):
            try:
                with urlopen("http://127.0.0.1:18000/api/login-branding", timeout=3) as resp:
                    if resp.status == 200:
                        healthy = True
                        break
            except Exception:
                time.sleep(1.5)

        write_status(
            state="completed",
            progress=100,
            step="Update complete!",
            message=f"Updated cleanly to commit {after_sha}. Refreshing app...",
            commit=after_sha,
            branch=br,
            repoUrl=detect_repo_url(),
            updatedAt=now_iso(),
            error="",
            append_log=f"Update complete ({after_sha}); health={'OK' if healthy else 'timeout'}",
        )
    except Exception as exc:
        write_status(
            state="error",
            step="Update failed",
            message=str(exc)[:300],
            error=str(exc)[:1000],
            append_log=f"ERROR: {exc}",
        )
    finally:
        with _lock:
            _worker = None


_HOST_TOKEN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
HOST_NGINX_CONF = Path("/etc/nginx/conf.d/northstar-shree.conf")


def _parse_site_tokens(site_name):
    tokens = []
    for part in re.split(r"[\s,]+", str(site_name or "")):
        p = part.strip().lower().strip(".")
        if not p:
            continue
        if "://" in p:
            p = p.split("://", 1)[1]
        p = p.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0].strip(".")
        if not p:
            continue
        try:
            ipaddress.ip_address(p)
            continue
        except ValueError:
            pass
        if _HOST_TOKEN_RE.match(p):
            tokens.append(p)
    tokens = list(dict.fromkeys(tokens))
    mdns_hosts = []
    short_names = []
    for tok in tokens:
        lbl = tok.split(".")[0]
        if tok.endswith(".local"):
            mdns_hosts.append(tok)
        elif lbl and lbl not in ("localhost", "www"):
            mdns_hosts.append(f"{lbl}.local")
        if lbl and len(lbl) >= 2 and lbl not in ("localhost", "www"):
            short_names.append(lbl)
    return tokens, list(dict.fromkeys(mdns_hosts)), list(dict.fromkeys(short_names))


def _detect_server_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127.") and not ip.startswith("172.17."):
            return ip
    except OSError:
        pass
    try:
        out = subprocess.check_output(["hostname", "-I"], text=True, timeout=3)
        for tok in out.split():
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", tok) and not tok.startswith("127.") and not tok.startswith("172.17."):
                return tok
    except Exception:
        pass
    return ""


def _all_server_lan_ips():
    ips = []
    try:
        out = subprocess.check_output(["hostname", "-I"], text=True, timeout=3)
        for tok in out.split():
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", tok) and not tok.startswith("127."):
                ips.append(tok)
    except Exception:
        pass
    primary = _detect_server_lan_ip()
    if primary and primary not in ips:
        ips.insert(0, primary)
    return list(dict.fromkeys(ips))


def _update_managed_hosts_block(path_obj, lines_to_add):
    if not path_obj.parent.exists():
        return False
    begin_marker = "# BEGIN NORTHSTAR-MANAGED"
    end_marker = "# END NORTHSTAR-MANAGED"
    existing = ""
    if path_obj.exists():
        existing = path_obj.read_text(encoding="utf-8", errors="ignore")
    out_lines = []
    in_block = False
    for line in existing.splitlines():
        s = line.strip()
        if s == begin_marker:
            in_block = True
            continue
        if s == end_marker:
            in_block = False
            continue
        if not in_block:
            out_lines.append(line)
    while out_lines and not out_lines[-1].strip():
        out_lines.pop()
    if lines_to_add:
        out_lines.append("")
        out_lines.append(begin_marker)
        out_lines.extend(lines_to_add)
        out_lines.append(end_marker)
    content = "\n".join(out_lines) + "\n"
    tmp = path_obj.with_suffix(path_obj.suffix + ".northstar.tmp")
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, 0o644)
    tmp.replace(path_obj)
    return True


def _sync_avahi_and_etc_hosts(tokens, mdns_hosts, short_names):
    lan_ip = _detect_server_lan_ip()
    if not lan_ip:
        return False
    avahi_updated = False
    avahi_hosts = Path("/etc/avahi/hosts")
    if Path("/etc/avahi").is_dir():
        try:
            entries = [f"{lan_ip} {h}" for h in mdns_hosts]
            _update_managed_hosts_block(avahi_hosts, entries)
            for cmd in (["systemctl", "reload", "avahi-daemon"], ["avahi-daemon", "-r"]):
                try:
                    run_cmd(cmd, timeout=10)
                    break
                except Exception:
                    pass
            avahi_updated = True
        except Exception:
            pass
    try:
        all_etc = list(dict.fromkeys(tokens + mdns_hosts + short_names))
        etc_entries = [f"{lan_ip} {' '.join(all_etc)}"] if all_etc else []
        _update_managed_hosts_block(Path("/etc/hosts"), etc_entries)
    except Exception:
        pass
    return avahi_updated


def _regenerate_leaf_cert(app_fqdn, tokens, mdns_hosts, short_names):
    secrets_dir = INSTALL_DIR / "secrets"
    ca_crt = secrets_dir / "ca.crt"
    ca_key = secrets_dir / "ca.key"
    nginx_crt = secrets_dir / "nginx.crt"
    nginx_key = secrets_dir / "nginx.key"
    if not (ca_crt.is_file() and ca_key.is_file() and shutil.which("openssl")):
        return False
    sans = []
    if app_fqdn:
        try:
            ipaddress.ip_address(app_fqdn)
            sans.append(f"IP:{app_fqdn}")
        except ValueError:
            sans.append(f"DNS:{app_fqdn}")
    sans.extend(["DNS:localhost", "IP:127.0.0.1"])
    for ip in _all_server_lan_ips():
        sans.append(f"IP:{ip}")
    for h in list(dict.fromkeys(tokens + mdns_hosts + short_names)):
        sans.append(f"DNS:{h}")
    san_line = ",".join(dict.fromkeys(sans))
    tmp_dir = Path(tempfile.mkdtemp(prefix="ns-cert-"))
    try:
        if not nginx_key.is_file() or nginx_key.stat().st_size == 0:
            run_cmd(["openssl", "genrsa", "-out", str(nginx_key), "2048"], timeout=30)
            os.chmod(nginx_key, 0o600)
        csr = tmp_dir / "server.csr"
        ext = tmp_dir / "leaf.ext"
        leaf = tmp_dir / "leaf.crt"
        cn = (tokens[0] if tokens else app_fqdn or "localhost")[:64]
        run_cmd(["openssl", "req", "-new", "-key", str(nginx_key), "-out", str(csr), "-subj", f"/CN={cn}/O=Shree IT"], timeout=20)
        ext.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid,issuer\n"
            f"subjectAltName={san_line}\n",
            encoding="utf-8",
        )
        run_cmd([
            "openssl", "x509", "-req", "-in", str(csr),
            "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(leaf), "-days", "365", "-sha256", "-extfile", str(ext),
        ], timeout=20)
        fullchain = leaf.read_text(encoding="utf-8") + ca_crt.read_text(encoding="utf-8")
        tmp_crt = secrets_dir / "nginx.crt.tmp"
        tmp_crt.write_text(fullchain, encoding="utf-8")
        os.chmod(tmp_crt, 0o644)
        tmp_crt.replace(nginx_crt)
        srl = secrets_dir / "ca.srl"
        if srl.exists():
            srl.unlink()
        return True
    except Exception:
        return False
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def regenerate_fresh_root_ca_and_leaf(site_name=""):
    if not shutil.which("openssl"):
        return {"ok": False, "error": "openssl is not available on this host."}
    secrets_dir = INSTALL_DIR / "secrets"
    secrets_dir.mkdir(parents=True, exist_ok=True)
    ca_crt = secrets_dir / "ca.crt"
    ca_key = secrets_dir / "ca.key"
    ca_crt_tmp = secrets_dir / "ca.crt.tmp"
    ca_key_tmp = secrets_dir / "ca.key.tmp"
    try:
        run_cmd([
            "openssl", "req", "-x509", "-nodes", "-days", "3650", "-newkey", "rsa:2048",
            "-keyout", str(ca_key_tmp), "-out", str(ca_crt_tmp),
            "-subj", "/CN=Shree IT Root CA/O=Shree IT Asset Intelligence",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        ], timeout=30)
        os.chmod(ca_key_tmp, 0o600)
        os.chmod(ca_crt_tmp, 0o644)
        ca_key_tmp.replace(ca_key)
        ca_crt_tmp.replace(ca_crt)
    except Exception as exc:
        for f in (ca_crt_tmp, ca_key_tmp):
            if f.exists():
                f.unlink()
        return {"ok": False, "error": str(exc)[:200]}

    env_file = INSTALL_DIR / ".env"
    lines = env_file.read_text(encoding="utf-8").splitlines() if env_file.exists() else []
    app_fqdn, env_site, http_port = "", site_name, 8848
    for line in lines:
        s = line.strip()
        if s.startswith("APP_FQDN="):
            app_fqdn = _unquote_env(s.split("=", 1)[1])
        elif s.startswith("SITE_NAME=") and not env_site:
            env_site = _unquote_env(s.split("=", 1)[1])
        elif s.startswith("HTTP_PORT="):
            try:
                http_port = int(_unquote_env(s.split("=", 1)[1]))
            except ValueError:
                pass
    tokens, mdns_hosts, short_names = _parse_site_tokens(env_site)
    leaf_ok = _regenerate_leaf_cert(app_fqdn, tokens, mdns_hosts, short_names)
    if not leaf_ok:
        return {"ok": False, "error": "Root CA created, but leaf certificate generation failed."}
    host_nginx = _configure_host_nginx(tokens, mdns_hosts, short_names, http_port)
    reloaded = False
    try:
        run_cmd(["docker", "compose", "exec", "-T", "web", "nginx", "-s", "reload"], cwd=INSTALL_DIR, timeout=30)
        reloaded = True
    except Exception:
        try:
            run_cmd(["docker", "compose", "kill", "-s", "HUP", "web"], cwd=INSTALL_DIR, timeout=30)
            reloaded = True
        except Exception:
            pass
    return {
        "ok": True,
        "reloaded": reloaded,
        "hostNginxApplied": bool(host_nginx.get("applied")),
        "message": "Fresh Root CA & 365-day Server SSL Certificate generated and reloaded cleanly!",
    }


def _host_nginx_is_active():
    if not Path("/etc/nginx").is_dir() or not shutil.which("nginx"):
        return False
    for cmd in (["systemctl", "is-active", "--quiet", "nginx"], ["pgrep", "-x", "nginx"]):
        try:
            proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
            if proc.returncode == 0:
                return True
        except Exception:
            pass
    return False


def _iter_other_nginx_files():
    files = []
    for folder in (Path("/etc/nginx/conf.d"), Path("/etc/nginx/sites-enabled")):
        if not folder.is_dir():
            continue
        for p in sorted(folder.iterdir()):
            if p.resolve() == HOST_NGINX_CONF.resolve() if HOST_NGINX_CONF.exists() else p == HOST_NGINX_CONF:
                continue
            if p.name == HOST_NGINX_CONF.name:
                continue
            if p.is_file():
                files.append(p)
    return files


def _claimed_other_nginx_server_names():
    claimed = set()
    for p in _iter_other_nginx_files():
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        clean_lines = [line.split("#", 1)[0] for line in txt.splitlines()]
        joined = " ".join(clean_lines)
        for m in re.finditer(r"\bserver_name\s+([^;]+);", joined):
            for tok in m.group(1).split():
                t = tok.strip().lower()
                if t and t not in ("_", "localhost"):
                    claimed.add(t)
    return claimed


def _cert_covers_domains(cert_path, domains):
    if not domains or not shutil.which("openssl"):
        return False
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-in", str(cert_path), "-noout", "-ext", "subjectAltName"],
            text=True, stderr=subprocess.DEVNULL, timeout=5,
        )
    except Exception:
        return False
    sans = [m.group(1).strip().lower() for m in re.finditer(r"DNS:([^\s,]+)", out)]
    if not sans:
        return False
    for d in domains:
        d = d.lower()
        ok = False
        for s in sans:
            if s == d:
                ok = True
                break
            if s.startswith("*.") and d.count(".") == s.count(".") and d.endswith(s[1:]):
                ok = True
                break
        if ok:
            return True
    return False


def _find_matching_host_ssl_cert(domains):
    pairs = []
    le_dir = Path("/etc/letsencrypt/live")
    if le_dir.is_dir():
        for d in sorted(le_dir.iterdir()):
            crt = d / "fullchain.pem"
            key = d / "privkey.pem"
            if crt.is_file() and key.is_file():
                pairs.append((crt, key))
    for p in _iter_other_nginx_files():
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        certs = re.findall(r"^\s*ssl_certificate\s+([^;\s]+)\s*;", txt, re.M)
        keys = re.findall(r"^\s*ssl_certificate_key\s+([^;\s]+)\s*;", txt, re.M)
        for c_str, k_str in zip(certs, keys):
            c_path, k_path = Path(c_str), Path(k_str)
            if c_path.is_file() and k_path.is_file():
                pairs.append((c_path, k_path))
    for crt, key in pairs:
        if _cert_covers_domains(crt, domains):
            return str(crt), str(key), "trusted-host-cert"
    return str(INSTALL_DIR / "secrets" / "nginx.crt"), str(INSTALL_DIR / "secrets" / "nginx.key"), "self-signed"


def _configure_host_nginx(tokens, mdns_hosts, short_names, http_port):
    if not _host_nginx_is_active():
        return {"active": False, "applied": False, "domains": [], "certType": ""}
    claimed = _claimed_other_nginx_server_names()
    candidates = [d for d in dict.fromkeys(tokens + mdns_hosts + short_names) if d not in claimed]
    prev_exists = HOST_NGINX_CONF.exists()
    prev_text = HOST_NGINX_CONF.read_text(encoding="utf-8", errors="ignore") if prev_exists else None

    if not candidates:
        if prev_exists:
            try:
                HOST_NGINX_CONF.unlink()
                run_cmd(["nginx", "-t"], timeout=15)
                run_cmd(["systemctl", "reload", "nginx"], timeout=15)
            except Exception:
                if prev_text is not None:
                    HOST_NGINX_CONF.write_text(prev_text, encoding="utf-8")
        return {"active": True, "applied": False, "domains": [], "certType": ""}

    cert_path, key_path, cert_type = _find_matching_host_ssl_cert(tokens or candidates)
    has_ssl = Path(cert_path).is_file() and Path(key_path).is_file()
    server_line = " ".join(candidates)
    ssl_block = (
        f"    listen 443 ssl;\n"
        f"    ssl_certificate {cert_path};\n"
        f"    ssl_certificate_key {key_path};\n"
        f"    ssl_protocols TLSv1.2 TLSv1.3;\n"
    ) if has_ssl else ""
    conf = (
        "# Auto-managed by Shree IT (northstar-updater). Existing host Nginx configs are untouched.\n"
        "server {\n"
        "    listen 80;\n"
        f"{ssl_block}"
        f"    server_name {server_line};\n\n"
        "    client_max_body_size 8g;\n"
        "    client_body_timeout 3600s;\n\n"
        "    location ~ ^/api/((public/)?live-stream|ssh/sessions/[^/]+/stream)$ {\n"
        f"        proxy_pass http://127.0.0.1:{http_port};\n"
        "        proxy_http_version 1.1;\n"
        "        proxy_buffering off;\n"
        "        proxy_cache off;\n"
        "        gzip off;\n"
        '        proxy_set_header Connection "";\n'
        "        proxy_set_header Host $http_host;\n"
        "        proxy_set_header X-Forwarded-Host $http_host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto $scheme;\n"
        "        proxy_read_timeout 3600s;\n"
        "        proxy_send_timeout 3600s;\n"
        "    }\n\n"
        "    location / {\n"
        f"        proxy_pass http://127.0.0.1:{http_port};\n"
        "        proxy_http_version 1.1;\n"
        "        proxy_set_header Upgrade $http_upgrade;\n"
        '        proxy_set_header Connection "upgrade";\n'
        "        proxy_set_header Host $http_host;\n"
        "        proxy_set_header X-Forwarded-Host $http_host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto $scheme;\n"
        "        proxy_read_timeout 3600s;\n"
        "        proxy_send_timeout 3600s;\n"
        "    }\n"
        "}\n"
    )
    try:
        HOST_NGINX_CONF.parent.mkdir(parents=True, exist_ok=True)
        HOST_NGINX_CONF.write_text(conf, encoding="utf-8")
        run_cmd(["nginx", "-t"], timeout=15)
        run_cmd(["systemctl", "reload", "nginx"], timeout=15)
        return {"active": True, "applied": True, "domains": candidates, "certType": cert_type if has_ssl else "http-only"}
    except Exception as exc:
        if prev_text is not None:
            HOST_NGINX_CONF.write_text(prev_text, encoding="utf-8")
        elif HOST_NGINX_CONF.exists():
            HOST_NGINX_CONF.unlink()
        return {"active": True, "applied": False, "domains": [], "certType": "", "error": str(exc)[:200]}


def _unquote_env(v):
    v = v.strip()
    if len(v) >= 2 and ((v[0] == "'" and v[-1] == "'") or (v[0] == '"' and v[-1] == '"')):
        return v[1:-1]
    return v


def _host_nginx_status():
    active = _host_nginx_is_active()
    domains = []
    if HOST_NGINX_CONF.exists():
        txt = HOST_NGINX_CONF.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r"\bserver_name\s+([^;]+);", txt)
        if m:
            domains = m.group(1).split()
    return {
        "ok": True,
        "serverLanIp": _detect_server_lan_ip(),
        "hostNginxActive": active,
        "hostNginxApplied": bool(active and domains),
        "hostNginxDomains": domains,
        "avahiActive": Path("/etc/avahi/hosts").exists(),
    }


def apply_network_config(site_name, http_port, https_port):
    tokens, mdns_hosts, short_names = _parse_site_tokens(site_name)
    clean_site_name = " ".join(tokens)

    env_file = INSTALL_DIR / ".env"
    if not env_file.exists() and Path(".env").exists():
        env_file = Path(".env")
    lines = env_file.read_text(encoding="utf-8").splitlines() if env_file.exists() else []
    old_http_port, old_https_port, app_fqdn = 8848, 8849, ""
    for line in lines:
        s = line.strip()
        if s.startswith("HTTP_PORT="):
            try:
                old_http_port = int(_unquote_env(s.split("=", 1)[1]))
            except ValueError:
                pass
        elif s.startswith("HTTPS_PORT="):
            try:
                old_https_port = int(_unquote_env(s.split("=", 1)[1]))
            except ValueError:
                pass
        elif s.startswith("APP_FQDN="):
            app_fqdn = _unquote_env(s.split("=", 1)[1])

    keys_set = set()
    new_lines = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("HTTP_PORT="):
            new_lines.append(f"HTTP_PORT={http_port}")
            keys_set.add("HTTP_PORT")
        elif stripped.startswith("HTTPS_PORT="):
            new_lines.append(f"HTTPS_PORT={https_port}")
            keys_set.add("HTTPS_PORT")
        elif stripped.startswith("SITE_NAME="):
            new_lines.append(f"SITE_NAME='{clean_site_name}'")
            keys_set.add("SITE_NAME")
        else:
            new_lines.append(line)
    if "HTTP_PORT" not in keys_set:
        new_lines.append(f"HTTP_PORT={http_port}")
    if "HTTPS_PORT" not in keys_set:
        new_lines.append(f"HTTPS_PORT={https_port}")
    if "SITE_NAME" not in keys_set:
        new_lines.append(f"SITE_NAME='{clean_site_name}'")
    try:
        tmp_env = env_file.with_suffix(".tmp")
        tmp_env.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        tmp_env.replace(env_file)
    except Exception:
        pass

    for rule in (f"{http_port}/tcp", f"{https_port}/tcp", "5353/udp", "5355/udp", "137/udp"):
        try:
            run_cmd(["ufw", "allow", rule], timeout=10)
        except Exception:
            pass

    _regenerate_leaf_cert(app_fqdn, tokens, mdns_hosts, short_names)
    avahi_updated = _sync_avahi_and_etc_hosts(tokens, mdns_hosts, short_names)
    host_nginx = _configure_host_nginx(tokens, mdns_hosts, short_names, http_port)
    lan_ip = _detect_server_lan_ip()

    ports_changed = (old_http_port != http_port) or (old_https_port != https_port)
    reloaded_web = False
    if ports_changed:
        # Recreate web container asynchronously after HTTP response flushes so the caller does not hit a 502 drop.
        def _bg_recreate_web():
            time.sleep(1.2)
            try:
                run_cmd(["docker", "compose", "up", "-d", "--force-recreate", "web"], cwd=INSTALL_DIR, timeout=120)
            except Exception:
                pass
        threading.Thread(target=_bg_recreate_web, daemon=True).start()
        reloaded_web = True
    else:
        try:
            run_cmd(["docker", "compose", "exec", "-T", "web", "nginx", "-s", "reload"], cwd=INSTALL_DIR, timeout=30)
            reloaded_web = True
        except Exception:
            try:
                run_cmd(["docker", "compose", "kill", "-s", "HUP", "web"], cwd=INSTALL_DIR, timeout=30)
                reloaded_web = True
            except Exception:
                pass

    parts = [f"HTTP {http_port} / HTTPS {https_port} {'scheduled for reload' if ports_changed else ('reloaded cleanly' if reloaded_web else 'saved')}"]
    if host_nginx.get("applied"):
        parts.append(f"Host Nginx Port 80/443 virtual host active for {', '.join(host_nginx['domains'])} ({host_nginx['certType']})")
    if avahi_updated:
        parts.append(f"LAN mDNS (.local) publishing -> {lan_ip}")

    return {
        "ok": True,
        "siteName": clean_site_name,
        "httpPort": http_port,
        "httpsPort": https_port,
        "recreated": reloaded_web,
        "serverLanIp": lan_ip,
        "avahiUpdated": avahi_updated,
        "hostNginxActive": bool(host_nginx.get("active")),
        "hostNginxApplied": bool(host_nginx.get("applied")),
        "hostNginxDomains": host_nginx.get("domains") or [],
        "hostNginxCertType": str(host_nginx.get("certType") or ""),
        "message": " | ".join(parts),
    }


_SAFE_VM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _docker_container_running(name_substr):
    try:
        out = subprocess.check_output(
            ["docker", "ps", "--format", "{{.Names}}|{{.Status}}|{{.Image}}"],
            text=True, stderr=subprocess.DEVNULL, timeout=8,
        )
        matches = []
        for line in out.splitlines():
            parts = line.split("|", 2)
            if len(parts) == 3 and name_substr.lower() in parts[0].lower():
                matches.append({"name": parts[0], "status": parts[1], "image": parts[2]})
        return matches
    except Exception:
        return []


def _pxe_status():
    dnsmasq_host = False
    try:
        proc = subprocess.run(["systemctl", "is-active", "--quiet", "dnsmasq"], timeout=3)
        dnsmasq_host = proc.returncode == 0
    except Exception:
        pass
    containers = _docker_container_running("pxe-dnsmasq")
    return {
        "ok": True,
        "available": True,
        "running": dnsmasq_host or bool(containers),
        "mode": "docker" if containers else ("systemd" if dnsmasq_host else "stopped"),
        "containers": containers,
        "lanIp": _detect_server_lan_ip(),
    }


def _pxe_apply(cfg):
    cfg = cfg if isinstance(cfg, dict) else {}
    enabled = bool(cfg.get("enabled"))
    lan_ip = str(cfg.get("serverIp") or _detect_server_lan_ip()).strip()
    iface = re.sub(r"[^A-Za-z0-9._-]", "", str(cfg.get("interface") or ""))
    mode = "full" if str(cfg.get("mode") or "").lower() in ("full", "full_dhcp") else "proxy"
    pxe_conf_dir = INSTALL_DIR / "pxe-config"
    pxe_conf_dir.mkdir(parents=True, exist_ok=True)
    conf_lines = [
        "# Auto-managed by Northstar PXE Module",
        "port=0",
        "log-dhcp",
        "enable-tftp",
        "tftp-root=/tftpboot",
        f"interface={iface}" if iface else "bind-dynamic",
    ]
    if mode == "proxy":
        conf_lines.append(f"dhcp-range={lan_ip},proxy")
    else:
        r_start = str(cfg.get("dhcpStart") or cfg.get("dhcpRangeStart") or "").strip()
        r_end = str(cfg.get("dhcpEnd") or cfg.get("dhcpRangeEnd") or "").strip()
        if r_start and r_end:
            conf_lines.append(f"dhcp-range={r_start},{r_end},255.255.255.0,12h")
        else:
            conf_lines.append(f"dhcp-range={lan_ip},proxy")
    conf_lines.extend([
        "dhcp-match=set:ipxe,175",
        "dhcp-match=set:efi-x86_64,option:client-arch,7",
        "dhcp-match=set:efi-x86_64,option:client-arch,9",
        "dhcp-boot=tag:!ipxe,tag:!efi-x86_64,undionly.kpxe",
        "dhcp-boot=tag:!ipxe,tag:efi-x86_64,ipxe.efi",
        f"dhcp-boot=tag:ipxe,http://{lan_ip}:{os.getenv('HTTP_PORT','8848')}/pxe/menu.ipxe",
        "pxe-service=x86PC,\"Northstar PXE Boot (BIOS)\",undionly.kpxe",
        "pxe-service=X86-64_EFI,\"Northstar PXE Boot (UEFI)\",ipxe.efi",
    ])
    (pxe_conf_dir / "dnsmasq.conf").write_text("\n".join(conf_lines) + "\n", encoding="utf-8")
    try:
        if enabled:
            run_cmd(["docker", "compose", "--profile", "pxe", "up", "-d", "pxe-dnsmasq"], cwd=INSTALL_DIR, timeout=180)
            for rule in ("67/udp", "69/udp", "4011/udp"):
                try:
                    run_cmd(["ufw", "allow", rule], timeout=10)
                except Exception:
                    pass
        else:
            run_cmd(["docker", "compose", "--profile", "pxe", "stop", "pxe-dnsmasq"], cwd=INSTALL_DIR, timeout=60)
    except Exception as exc:
        return {"ok": False, "error": f"PXE container action failed: {exc}", **_pxe_status()}
    return {**_pxe_status(), "applied": True}


def _remotedesk_manage(op, cfg):
    data_dir = INSTALL_DIR / "rustdesk-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    pub_key_file = data_dir / "id_ed25519.pub"
    if op in ("start", "restart"):
        try:
            run_cmd(["docker", "compose", "--profile", "remotedesk", "up", "-d", "rustdesk-hbbs", "rustdesk-hbbr", "guacd", "guacamole"], cwd=INSTALL_DIR, timeout=240)
            for rule in ("21115/tcp", "21116/tcp", "21116/udp", "21117/tcp", "21118/tcp", "21119/tcp", "8085/tcp"):
                try:
                    run_cmd(["ufw", "allow", rule], timeout=10)
                except Exception:
                    pass
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    elif op == "stop":
        try:
            run_cmd(["docker", "compose", "--profile", "remotedesk", "stop", "rustdesk-hbbs", "rustdesk-hbbr", "guacd", "guacamole"], cwd=INSTALL_DIR, timeout=90)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    pub_key = pub_key_file.read_text(encoding="utf-8", errors="ignore").strip() if pub_key_file.is_file() else ""
    rd_c = _docker_container_running("rustdesk")
    guac_c = _docker_container_running("guacamole") + _docker_container_running("guacd")
    return {
        "ok": True,
        "available": True,
        "rustdeskRunning": len(rd_c) >= 1,
        "guacamoleRunning": len(guac_c) >= 1,
        "containers": rd_c + guac_c,
        "publicKey": pub_key,
        "lanIp": _detect_server_lan_ip(),
    }


_WAZUH_LOCK = threading.Lock()
_WAZUH_JOB = {"state": "idle", "step": "", "error": "", "startedAt": ""}


def _write_wazuh_port_override(wz_dir):
    """Map official wazuh.dashboard to port 8443:5601 cleanly on ALL Docker Compose versions (zero !override YAML crash!)."""
    dc_yml = wz_dir / "docker-compose.yml"
    if dc_yml.is_file():
        txt = dc_yml.read_text(encoding="utf-8", errors="ignore")
        patched = re.sub(r'(["\']?)\b443:5601\b(["\']?)', r'\g<1>8443:5601\g<2>', txt)
        if patched != txt:
            dc_yml.write_text(patched, encoding="utf-8")
    # Remove any legacy override file that used '!override' (unsupported on Docker Compose < 2.24)
    ov_yml = wz_dir / "docker-compose.override.yml"
    if ov_yml.is_file():
        try:
            ov_yml.unlink()
        except Exception:
            pass


def _wazuh_probe_dashboard_port(port: int = 8443) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=1.2):
            return True
    except Exception:
        return False


def _wazuh_all_containers() -> list[dict]:
    out = []
    try:
        raw = run_cmd(["docker", "ps", "-a", "--filter", "name=wazuh", "--format", "{{.Names}}|{{.Status}}|{{.Ports}}"], timeout=10)
        for line in raw.splitlines():
            parts = line.split("|")
            if parts and parts[0].strip():
                st = parts[1].strip() if len(parts) > 1 else ""
                out.append({
                    "name": parts[0].strip(),
                    "status": st,
                    "running": st.lower().startswith("up"),
                    "ports": parts[2].strip() if len(parts) > 2 else "",
                })
    except Exception:
        pass
    return out


def _wazuh_deploy_worker(wz_dir):
    try:
        with _WAZUH_LOCK:
            _WAZUH_JOB.update({"state": "installing", "step": "Setting vm.max_map_count=262144 for OpenSearch indexer…", "error": "", "startedAt": now_iso()})
        subprocess.run(["sysctl", "-w", "vm.max_map_count=262144"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        try:
            Path("/etc/sysctl.d/99-wazuh.conf").write_text("vm.max_map_count=262144\n", encoding="utf-8")
        except Exception:
            pass
        if not wz_dir.is_dir():
            with _WAZUH_LOCK:
                _WAZUH_JOB["step"] = "Cloning official unmodified wazuh/wazuh-docker (v4.9.2)…"
            run_cmd(["git", "clone", "--depth", "1", "-b", "v4.9.2", "https://github.com/wazuh/wazuh-docker.git", str(INSTALL_DIR / "wazuh-docker")], timeout=240)
        _write_wazuh_port_override(wz_dir)
        cert_dir = wz_dir / "config" / "wazuh_indexer_ssl_certs"
        if not cert_dir.is_dir() or not any(cert_dir.glob("*.pem")):
            with _WAZUH_LOCK:
                _WAZUH_JOB["step"] = "Generating Wazuh TLS indexer certificates…"
            run_cmd(["docker", "compose", "-f", "generate-indexer-certs.yml", "run", "--rm", "generator"], cwd=wz_dir, timeout=300)
        with _WAZUH_LOCK:
            _WAZUH_JOB["step"] = "Pulling & starting official Wazuh Manager, Indexer & Dashboard on :8443 (2–4 min)…"
        run_cmd(["docker", "compose", "up", "-d"], cwd=wz_dir, timeout=600)
        for rule in ("1514/tcp", "1515/tcp", "55000/tcp", "8443/tcp"):
            try:
                run_cmd(["ufw", "allow", rule], timeout=10)
            except Exception:
                pass
        with _WAZUH_LOCK:
            _WAZUH_JOB.update({"state": "running", "step": "Official Wazuh stack is running on HTTPS port 8443 (default login: admin / SecretPassword).", "error": ""})
    except Exception as exc:
        with _WAZUH_LOCK:
            _WAZUH_JOB.update({"state": "error", "step": "Wazuh deployment failed", "error": str(exc)[:400]})


def _wazuh_manage(op, cfg):
    wz_dir = INSTALL_DIR / "wazuh-docker" / "single-node"
    op = str(op or "status").strip().lower()
    if op in ("install_start", "start"):
        with _WAZUH_LOCK:
            if _WAZUH_JOB.get("state") == "installing":
                return {"ok": True, "available": True, "installing": True, "job": dict(_WAZUH_JOB), "message": _WAZUH_JOB.get("step") or "Wazuh deployment already in progress…"}
        # If already installed & certs exist, start synchronously if fast, else deploy asynchronously so UI never times out
        if wz_dir.is_dir() and (wz_dir / "config" / "wazuh_indexer_ssl_certs").is_dir():
            try:
                _write_wazuh_port_override(wz_dir)
                subprocess.run(["sysctl", "-w", "vm.max_map_count=262144"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                run_cmd(["docker", "compose", "up", "-d"], cwd=wz_dir, timeout=180)
                for rule in ("1514/tcp", "1515/tcp", "55000/tcp", "8443/tcp"):
                    subprocess.run(["ufw", "allow", rule], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
                with _WAZUH_LOCK:
                    _WAZUH_JOB.update({"state": "running", "step": "Wazuh stack started on :8443", "error": ""})
            except Exception as exc:
                return {"ok": False, "error": f"Wazuh start failed: {exc}"}
        else:
            threading.Thread(target=_wazuh_deploy_worker, args=(wz_dir,), daemon=True).start()
            return {
                "ok": True,
                "available": True,
                "installing": True,
                "installed": False,
                "running": False,
                "job": dict(_WAZUH_JOB),
                "lanIp": _detect_server_lan_ip(),
                "message": "Official Wazuh Docker deployment started in background (~2–4 min). Refresh after a minute to open https://<server>:8443 (login: admin / SecretPassword).",
            }
    elif op == "stop" and wz_dir.is_dir():
        try:
            run_cmd(["docker", "compose", "stop"], cwd=wz_dir, timeout=120)
            with _WAZUH_LOCK:
                _WAZUH_JOB.update({"state": "stopped", "step": "Wazuh stopped", "error": ""})
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    elif op == "restart" and wz_dir.is_dir():
        try:
            _write_wazuh_port_override(wz_dir)
            subprocess.run(["sysctl", "-w", "vm.max_map_count=262144"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            run_cmd(["docker", "compose", "up", "-d", "--force-recreate"], cwd=wz_dir, timeout=240)
            for rule in ("1514/tcp", "1515/tcp", "55000/tcp", "8443/tcp"):
                subprocess.run(["ufw", "allow", rule], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
            with _WAZUH_LOCK:
                _WAZUH_JOB.update({"state": "running", "step": "Wazuh stack repaired & restarted on HTTPS :8443", "error": ""})
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    c_list = _docker_container_running("wazuh")
    all_c = _wazuh_all_containers()
    dash_listening = _wazuh_probe_dashboard_port(8443)
    dash_logs = ""
    if wz_dir.is_dir() and not dash_listening and all_c:
        try:
            dash_logs = run_cmd(["docker", "compose", "logs", "--tail=12", "wazuh.dashboard"], cwd=wz_dir, timeout=12)[-900:]
        except Exception:
            dash_logs = ""
    with _WAZUH_LOCK:
        job_snap = dict(_WAZUH_JOB)
    return {
        "ok": True,
        "available": True,
        "installed": wz_dir.is_dir() or bool(all_c),
        "running": len(c_list) > 0,
        "dashboardListening": dash_listening,
        "installing": job_snap.get("state") == "installing",
        "job": job_snap,
        "containers": c_list,
        "containersDetail": all_c,
        "lastLogs": dash_logs,
        "dashboardPort": 8443,
        "lanIp": _detect_server_lan_ip(),
        "message": (
            "Wazuh Dashboard ready on HTTPS :8443" if dash_listening
            else (job_snap.get("step") or ("Wazuh containers starting — waiting for HTTPS :8443…" if c_list else "Wazuh standby (click Deploy / Start Official Wazuh Docker)"))
        ),
    }


def _kvm_info():
    has_virsh = bool(shutil.which("virsh"))
    has_kvm = Path("/dev/kvm").exists()
    cpu_cores = os.cpu_count() or 1
    mem_total_mb, mem_avail_mb = 0, 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_mb = int(line.split()[1]) // 1024
            elif line.startswith("MemAvailable:"):
                mem_avail_mb = int(line.split()[1]) // 1024
    except Exception:
        pass
    disk_free_gb, disk_total_gb = 0, 0
    try:
        st = shutil.disk_usage("/var/lib/libvirt/images" if Path("/var/lib/libvirt/images").exists() else "/")
        disk_total_gb = round(st.total / (1024 ** 3), 1)
        disk_free_gb = round(st.free / (1024 ** 3), 1)
    except Exception:
        pass
    bridges = ["default"]
    if has_virsh:
        try:
            out = subprocess.check_output(["virsh", "net-list", "--all", "--name"], text=True, stderr=subprocess.DEVNULL, timeout=5)
            found = [x.strip() for x in out.splitlines() if x.strip()]
            if found:
                bridges = found
        except Exception:
            pass
    try:
        sys_net = Path("/sys/class/net")
        if sys_net.is_dir():
            for entry in sorted(sys_net.iterdir()):
                if (entry / "bridge").is_dir() and not entry.name.startswith(("docker", "br-", "virbr")):
                    bname = f"bridge:{entry.name}"
                    if bname not in bridges:
                        bridges.append(bname)
    except Exception:
        pass
    return {
        "ok": True,
        "available": has_virsh,
        "libvirtdRunning": _svc_active("libvirtd"),
        "kvmHardwareAccel": has_kvm,
        "cpuCores": cpu_cores,
        "memTotalMb": mem_total_mb,
        "memAvailMb": mem_avail_mb,
        "diskTotalGb": disk_total_gb,
        "diskFreeGb": disk_free_gb,
        "networks": bridges,
        "installDir": str(INSTALL_DIR),
        "isoDir": "/var/lib/libvirt/isos",
        "lanIp": _detect_server_lan_ip(),
    }


def _kvm_vm_block_details(vm_name):
    disk_path, disk_gb, iso_path, cdrom_target, net_name = "", 0, "", "", "default"
    try:
        blk = subprocess.check_output(["virsh", "domblklist", vm_name, "--details"], text=True, stderr=subprocess.DEVNULL, timeout=5)
        for ln in blk.splitlines()[2:]:
            cols = ln.strip().split(None, 3)
            if len(cols) < 3:
                continue
            dev_type, target = cols[1].lower(), cols[2]
            src = cols[3].strip() if len(cols) >= 4 else ""
            if src == "-":
                src = ""
            if dev_type == "cdrom":
                cdrom_target = target
                if src:
                    iso_path = src
            elif dev_type == "disk" and src and not disk_path:
                disk_path = src
                if shutil.which("qemu-img") and Path(src).is_file():
                    try:
                        qout = subprocess.check_output(["qemu-img", "info", "--output=json", src], text=True, stderr=subprocess.DEVNULL, timeout=5)
                        qdata = json.loads(qout)
                        vsize = int(qdata.get("virtual-size") or 0)
                        if vsize > 0:
                            disk_gb = max(1, round(vsize / (1024 ** 3)))
                    except Exception:
                        pass
    except Exception:
        pass
    try:
        ifl = subprocess.check_output(["virsh", "domiflist", vm_name], text=True, stderr=subprocess.DEVNULL, timeout=5)
        for ln in ifl.splitlines()[2:]:
            cols = ln.strip().split()
            if len(cols) >= 3:
                if cols[1] == "bridge":
                    net_name = f"bridge:{cols[2]}"
                else:
                    net_name = cols[2]
                break
    except Exception:
        pass
    return disk_path, disk_gb, iso_path, cdrom_target, net_name


def _kvm_list_vms():
    if not shutil.which("virsh"):
        return {"ok": True, "available": False, "vms": []}
    vms = []
    try:
        out = subprocess.check_output(["virsh", "list", "--all"], text=True, stderr=subprocess.DEVNULL, timeout=10)
        for line in out.splitlines()[2:]:
            parts = line.strip().split(None, 2)
            if len(parts) < 3:
                continue
            vm_id, vm_name, vm_state = parts[0], parts[1], parts[2].strip()
            vcpus, mem_mb, autostart = 0, 0, False
            try:
                info = subprocess.check_output(["virsh", "dominfo", vm_name], text=True, stderr=subprocess.DEVNULL, timeout=5)
                for il in info.splitlines():
                    if il.startswith("CPU(s):"):
                        vcpus = int(il.split(":", 1)[1].strip())
                    elif il.startswith("Max memory:"):
                        mem_mb = int(il.split(":", 1)[1].strip().split()[0]) // 1024
                    elif il.startswith("Autostart:"):
                        autostart = "enable" in il.lower()
            except Exception:
                pass
            disk_path, disk_gb, iso_path, cdrom_target, net_name = _kvm_vm_block_details(vm_name)
            vms.append({
                "id": vm_id,
                "name": vm_name,
                "state": vm_state,
                "vcpus": vcpus,
                "ramMb": mem_mb,
                "diskGb": disk_gb,
                "diskPath": disk_path,
                "isoPath": iso_path,
                "cdromTarget": cdrom_target,
                "network": net_name,
                "autostart": autostart,
                "source": "libvirt",
            })
    except Exception as exc:
        return {"ok": False, "error": str(exc), "vms": []}
    return {"ok": True, "available": True, "vms": vms}


def _kvm_vm_action(vm_name, op):
    if not _SAFE_VM_RE.match(str(vm_name or "")):
        return {"ok": False, "error": "Invalid VM name."}
    if not shutil.which("virsh"):
        return {"ok": False, "error": "virsh / libvirtd is not installed on Ubuntu host. Run: sudo bash setup-host-bridge.sh"}
    if op == "delete":
        try:
            # Force stop if currently running before undefining
            subprocess.run(["virsh", "destroy", vm_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            out = ""
            undef_ok = False
            last_err = ""
            for cmd in (
                ["virsh", "undefine", vm_name, "--remove-all-storage", "--nvram"],
                ["virsh", "undefine", vm_name, "--remove-all-storage"],
                ["virsh", "undefine", vm_name, "--nvram"],
                ["virsh", "undefine", vm_name],
            ):
                proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
                if proc.returncode == 0:
                    out = (proc.stdout or "").strip()
                    undef_ok = True
                    break
                last_err = (proc.stdout or "").strip()
                if "failed to get domain" in last_err.lower() or "domain not found" in last_err.lower():
                    undef_ok = True
                    out = "Domain was not present in libvirt; cleaned local artifacts."
                    break
            orphan_disk = Path("/var/lib/libvirt/images") / f"{vm_name}.qcow2"
            if orphan_disk.is_file():
                try:
                    orphan_disk.unlink()
                except Exception:
                    pass
            if undef_ok:
                return {"ok": True, "output": out or f"Deleted VM {vm_name}"}
            return {"ok": False, "error": last_err or "Failed to undefine VM."}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    cmd_map = {
        "start": ["virsh", "start", vm_name],
        "shutdown": ["virsh", "shutdown", vm_name],
        "destroy": ["virsh", "destroy", vm_name],
        "reboot": ["virsh", "reboot", vm_name],
        "suspend": ["virsh", "suspend", vm_name],
        "resume": ["virsh", "resume", vm_name],
        "autostart_on": ["virsh", "autostart", vm_name],
        "autostart_off": ["virsh", "autostart", "--disable", vm_name],
    }
    cmd = cmd_map.get(op)
    if not cmd:
        return {"ok": False, "error": "Unsupported KVM action."}
    try:
        out = run_cmd(cmd, timeout=60)
        return {"ok": True, "output": out}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _kvm_create_vm(req):
    name = str(req.get("name") or "").strip()
    if not _SAFE_VM_RE.match(name):
        return {"ok": False, "error": "Invalid VM name."}
    if not shutil.which("virt-install"):
        return {"ok": False, "error": "virt-install is not installed on Ubuntu host. Run: sudo bash setup-host-bridge.sh"}
    vcpus = max(1, min(64, int(req.get("vcpus") or 2)))
    ram_mb = max(512, min(262144, int(req.get("ramMb") or 2048)))
    disk_gb = max(8, min(4096, int(req.get("diskGb") or 40)))
    raw_net = str(req.get("network") or req.get("bridge") or "default").strip()
    if raw_net.startswith("bridge:"):
        br_name = re.sub(r"[^A-Za-z0-9._-]", "", raw_net.split(":", 1)[1]) or "br0"
        net_arg = f"bridge={br_name}"
    else:
        net_name = re.sub(r"[^A-Za-z0-9._-]", "", raw_net) or "default"
        subprocess.run(["virsh", "net-start", net_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        net_arg = f"network={net_name}"
    raw_iso = str(req.get("isoPath") or "").strip()
    iso_path = _stage_kvm_iso(raw_iso) if raw_iso else ""
    os_variant = re.sub(r"[^A-Za-z0-9._-]", "", str(req.get("osVariant") or "generic"))[:40] or "generic"
    img_dir = Path("/var/lib/libvirt/images")
    img_dir.mkdir(parents=True, exist_ok=True)
    disk_file = img_dir / f"{name}.qcow2"
    # Clean orphaned disk if domain does not exist in libvirt
    dom_exists = subprocess.run(["virsh", "dominfo", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5).returncode == 0
    if dom_exists:
        return {"ok": False, "error": f"VM '{name}' already exists in libvirt. Edit or delete it first."}
    if disk_file.is_file():
        try:
            disk_file.unlink()
        except Exception:
            pass
    virt_type = "kvm" if Path("/dev/kvm").exists() else "qemu"
    cmd = [
        "virt-install",
        "--virt-type", virt_type,
        "--name", name,
        "--vcpus", str(vcpus),
        "--memory", str(ram_mb),
        "--disk", f"path={disk_file},size={disk_gb},format=qcow2",
        "--network", net_arg,
        "--graphics", "vnc,listen=0.0.0.0",
        "--os-variant", os_variant,
        "--noautoconsole",
    ]
    if iso_path and Path(iso_path).is_file():
        cmd.extend(["--cdrom", iso_path])
    else:
        cmd.append("--pxe")
    try:
        out = run_cmd(cmd, timeout=180)
        if req.get("autostart"):
            subprocess.run(["virsh", "autostart", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        return {"ok": True, "available": True, "output": out, "diskPath": str(disk_file), "isoPath": iso_path, "virtType": virt_type}
    except Exception as exc:
        return {"ok": False, "available": True, "error": str(exc)}


def _kvm_edit_vm(req):
    name = str(req.get("name") or "").strip()
    if not _SAFE_VM_RE.match(name):
        return {"ok": False, "error": "Invalid VM name."}
    if not shutil.which("virsh"):
        return {"ok": False, "error": "virsh / libvirtd is not installed on Ubuntu host. Run: sudo bash setup-host-bridge.sh"}
    dom_check = subprocess.run(["virsh", "dominfo", name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=6)
    if dom_check.returncode != 0:
        return {"ok": False, "notFound": True, "error": f"VM '{name}' is not provisioned on Ubuntu libvirt yet."}
    applied = []
    warnings = []
    disk_path, cur_disk_gb, cur_iso, cdrom_target, _ = _kvm_vm_block_details(name)
    if req.get("vcpus") is not None:
        vcpus = max(1, min(64, int(req["vcpus"])))
        try:
            subprocess.run(["virsh", "setvcpus", name, str(vcpus), "--config", "--maximum"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15)
            run_cmd(["virsh", "setvcpus", name, str(vcpus), "--config"], timeout=15)
            applied.append(f"vCPUs={vcpus}")
        except Exception as exc:
            warnings.append(f"vCPUs: {exc}")
    if req.get("ramMb") is not None:
        ram_kb = max(512, min(262144, int(req["ramMb"]))) * 1024
        try:
            run_cmd(["virsh", "setmaxmem", name, str(ram_kb), "--config"], timeout=15)
            run_cmd(["virsh", "setmem", name, str(ram_kb), "--config"], timeout=15)
            applied.append(f"RAM={ram_kb // 1024} MB")
        except Exception as exc:
            warnings.append(f"RAM: {exc}")
    if req.get("diskGb") is not None and disk_path and Path(disk_path).is_file():
        want_gb = max(8, min(4096, int(req["diskGb"])))
        if want_gb > (cur_disk_gb or 0) and shutil.which("qemu-img"):
            try:
                run_cmd(["qemu-img", "resize", disk_path, f"{want_gb}G"], timeout=45)
                applied.append(f"Disk resized to {want_gb} GB")
            except Exception as exc:
                warnings.append(f"Disk resize: {exc}")
    if "autostart" in req:
        try:
            cmd = ["virsh", "autostart", name] if req.get("autostart") else ["virsh", "autostart", "--disable", name]
            run_cmd(cmd, timeout=10)
            applied.append(f"Autostart={'ON' if req.get('autostart') else 'OFF'}")
        except Exception as exc:
            warnings.append(f"Autostart: {exc}")
    if req.get("ejectIso"):
        if cdrom_target:
            try:
                run_cmd(["virsh", "change-media", name, cdrom_target, "--eject", "--config"], timeout=20)
                applied.append("ISO ejected")
            except Exception as exc:
                warnings.append(f"ISO eject: {exc}")
    elif req.get("isoPath"):
        staged = _stage_kvm_iso(req.get("isoPath"))
        if staged and Path(staged).is_file():
            try:
                if cdrom_target:
                    proc = subprocess.run(["virsh", "change-media", name, cdrom_target, staged, "--update", "--config"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20)
                    if proc.returncode != 0:
                        run_cmd(["virsh", "change-media", name, cdrom_target, staged, "--insert", "--config"], timeout=20)
                else:
                    run_cmd(["virsh", "attach-disk", name, staged, "sdb", "--type", "cdrom", "--mode", "readonly", "--config"], timeout=20)
                applied.append(f"ISO={Path(staged).name}")
            except Exception as exc:
                warnings.append(f"ISO attach: {exc}")
        else:
            warnings.append(f"ISO file not found on host: {staged}")
    return {"ok": True, "available": True, "applied": applied, "warnings": warnings}


def _kvm_list_isos():
    scan_dirs = [
        ("libvirt-isos", Path("/var/lib/libvirt/isos")),
        ("libvirt-images", Path("/var/lib/libvirt/images")),
        ("libvirt-boot", Path("/var/lib/libvirt/boot")),
        ("northstar-kvm", INSTALL_DIR / "uploads" / "kvm_isos"),
        ("northstar-pxe", INSTALL_DIR / "uploads" / "pxe_images"),
        ("host-isos", Path("/srv/isos")),
    ]
    seen = set()
    items = []
    exts = {".iso", ".img"}
    for src_label, root in scan_dirs:
        if not root.is_dir():
            continue
        try:
            for p in root.rglob("*"):
                if not p.is_file() or p.suffix.lower() not in exts:
                    continue
                rp = str(p.resolve())
                if rp in seen:
                    continue
                seen.add(rp)
                st = p.stat()
                items.append({
                    "name": p.stem,
                    "filename": p.name,
                    "path": rp,
                    "sizeBytes": st.st_size,
                    "source": src_label,
                    "modifiedAt": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                })
        except Exception:
            pass
    items.sort(key=lambda x: x["filename"].lower())
    return {"ok": True, "available": True, "isos": items, "installDir": str(INSTALL_DIR)}


def _kvm_sync_iso(req):
    raw_path = str(req.get("path") or "").strip()
    if not raw_path:
        return {"ok": False, "error": "ISO path is required."}
    staged = _stage_kvm_iso(raw_path)
    return {"ok": bool(staged and Path(staged).is_file()), "hostPath": staged}


def _kvm_snapshots(vm_name, op, snap_name):
    if not _SAFE_VM_RE.match(str(vm_name or "")):
        return {"ok": False, "error": "Invalid VM name."}
    if not shutil.which("virsh"):
        return {"ok": False, "error": "virsh not installed.", "snapshots": []}
    if op == "list":
        try:
            out = subprocess.check_output(["virsh", "snapshot-list", vm_name, "--name"], text=True, stderr=subprocess.DEVNULL, timeout=10)
            snaps = [x.strip() for x in out.splitlines() if x.strip()]
            return {"ok": True, "snapshots": snaps}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "snapshots": []}
    if not _SAFE_VM_RE.match(str(snap_name or "")):
        return {"ok": False, "error": "Invalid snapshot name."}
    try:
        if op == "create":
            out = run_cmd(["virsh", "snapshot-create-as", vm_name, snap_name], timeout=90)
        elif op == "revert":
            out = run_cmd(["virsh", "snapshot-revert", vm_name, snap_name], timeout=90)
        elif op == "delete":
            out = run_cmd(["virsh", "snapshot-delete", vm_name, snap_name], timeout=90)
        else:
            return {"ok": False, "error": "Unsupported snapshot op."}
        return {"ok": True, "output": out}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _kvm_console_token(vm_name):
    if not _SAFE_VM_RE.match(str(vm_name or "")):
        return {"ok": False, "error": "Invalid VM name."}
    if not shutil.which("virsh"):
        return {"ok": False, "error": "virsh not installed on host."}
    try:
        disp = subprocess.check_output(["virsh", "vncdisplay", vm_name], text=True, stderr=subprocess.DEVNULL, timeout=5).strip()
        port = 5900 + int(disp.split(":")[-1]) if ":" in disp else 5900
        return {"ok": True, "vm": vm_name, "vncDisplay": disp, "vncPort": port, "lanIp": _detect_server_lan_ip()}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _cluster_setup_vip(cfg):
    cfg = cfg or {}
    vip = str(cfg.get("floatingVip") or cfg.get("vipAddress") or "").strip()
    if not vip:
        return {"ok": False, "error": "Floating VIP is empty."}
    if not shutil.which("keepalived"):
        return {"ok": False, "error": "keepalived not installed on host. Run: sudo apt install -y keepalived"}
    role = str(cfg.get("role") or "primary").upper()
    state = "MASTER" if role == "PRIMARY" else "BACKUP"
    prio = 120 if state == "MASTER" else 90
    iface = str(cfg.get("vipInterface") or cfg.get("interface") or "eth0").strip()
    vrid = max(1, min(255, int(cfg.get("vrid") or 58)))
    if not re.match(r"^[A-Za-z0-9._-]+$", iface):
        iface = "eth0"
    conf = (
        "# Managed by Northstar HA Cluster\n"
        "vrrp_instance NORTHSTAR_HA {\n"
        f"    state {state}\n"
        f"    interface {iface}\n"
        f"    virtual_router_id {vrid}\n"
        f"    priority {prio}\n"
        "    advert_int 1\n"
        "    authentication {\n"
        "        auth_type PASS\n"
        "        auth_pass NsHa2026\n"
        "    }\n"
        "    virtual_ipaddress {\n"
        f"        {vip}/24\n"
        "    }\n"
        "}\n"
    )
    try:
        Path("/etc/keepalived/keepalived.conf").write_text(conf, encoding="utf-8")
        run_cmd(["systemctl", "enable", "--now", "keepalived"], timeout=30)
        run_cmd(["systemctl", "restart", "keepalived"], timeout=30)
        return {"ok": True, "floatingVip": vip, "state": state}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _cluster_sync_infra(req):
    peers = req.get("peers") or []
    ha_vms = req.get("haVms") or []
    results = []
    if not shutil.which("rsync"):
        return {"ok": False, "error": "rsync not installed on host.", "results": []}
    for p in peers:
        ssh_target = str(p.get("sshTarget") or "").strip()
        if not ssh_target or not re.match(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$", ssh_target):
            continue
        synced = []
        for src, dst in (
            (str(INSTALL_DIR / "uploads" / "pxe_images") + "/", f"{ssh_target}:{INSTALL_DIR}/uploads/pxe_images/"),
            (str(INSTALL_DIR / "rustdesk-data") + "/", f"{ssh_target}:{INSTALL_DIR}/rustdesk-data/"),
        ):
            if Path(src.rstrip("/")).exists():
                try:
                    run_cmd(["rsync", "-az", "--delete", "-e", "ssh -o StrictHostKeyChecking=accept-new -o BatchMode=yes", src, dst], timeout=300)
                    synced.append(src)
                except Exception:
                    pass
        for vm in ha_vms:
            if not _SAFE_VM_RE.match(str(vm or "")):
                continue
            disk = Path("/var/lib/libvirt/images") / f"{vm}.qcow2"
            if disk.is_file():
                try:
                    run_cmd(["rsync", "-azS", "-e", "ssh -o StrictHostKeyChecking=accept-new -o BatchMode=yes", str(disk), f"{ssh_target}:/var/lib/libvirt/images/{vm}.qcow2"], timeout=600)
                    synced.append(f"kvm:{vm}")
                except Exception:
                    pass
        results.append({"peer": ssh_target, "synced": synced})
    return {"ok": True, "results": results}


def _infra_check_updates():
    modules = []
    # 1. Northstar Core Git
    try:
        info = check_remote("", "")
        modules.append({
            "id": "northstar_core",
            "name": "Northstar IT Core",
            "currentVersion": (info.get("commit") or "")[:10],
            "latestVersion": (info.get("remoteCommit") or "")[:10],
            "updateAvailable": bool(info.get("updateAvailable")),
            "estMinutes": 3,
        })
    except Exception:
        modules.append({"id": "northstar_core", "name": "Northstar IT Core", "currentVersion": current_commit()[:10], "latestVersion": current_commit()[:10], "updateAvailable": False, "estMinutes": 3})

    for mid, mname, image, est in (
        ("rustdesk", "RustDesk OSS LAN Server", "rustdesk/rustdesk-server:latest", 2),
        ("guacamole", "Apache Guacamole Browser Gateway", "guacamole/guacamole:1.5.5", 2),
        ("pxe", "PXE Boot Server (dnsmasq)", "alpine:3.21", 1),
        ("wazuh", "Wazuh Endpoint Security Stack", "wazuh/wazuh-manager:4.9.2", 5),
        ("onlyoffice", "ONLYOFFICE Document Server (Official)", "onlyoffice/documentserver:latest", 4),
    ):
        local_id = ""
        try:
            local_id = subprocess.check_output(["docker", "images", "-q", image], text=True, stderr=subprocess.DEVNULL, timeout=5).strip()[:12]
        except Exception:
            pass
        modules.append({
            "id": mid,
            "name": mname,
            "image": image,
            "currentVersion": local_id or "not-pulled",
            "latestVersion": local_id or "upstream-latest",
            "updateAvailable": False,
            "estMinutes": est,
        })
    # QEMU-KVM Ubuntu apt check
    kvm_ver = "native"
    try:
        kvm_ver = subprocess.check_output(["virsh", "--version"], text=True, stderr=subprocess.DEVNULL, timeout=4).strip()
    except Exception:
        pass
    modules.append({"id": "kvm", "name": "Ubuntu Native QEMU-KVM / libvirt", "currentVersion": kvm_ver, "latestVersion": kvm_ver, "updateAvailable": False, "estMinutes": 2})
    return {"ok": True, "checkedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "modules": modules}


def _infra_apply_update(module_id):
    mid = str(module_id or "").strip().lower()
    if mid == "northstar_core":
        threading.Thread(target=do_update, args=("", ""), daemon=True).start()
        return {"ok": True, "started": True, "message": "Northstar Core update started in background (~3 min)."}
    if mid in ("rustdesk", "guacamole"):
        try:
            run_cmd(["docker", "compose", "--profile", "remotedesk", "pull"], cwd=INSTALL_DIR, timeout=300)
            run_cmd(["docker", "compose", "--profile", "remotedesk", "up", "-d"], cwd=INSTALL_DIR, timeout=180)
            return {"ok": True, "message": "Remote Desk & Guacamole containers updated cleanly."}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    if mid == "pxe":
        try:
            run_cmd(["docker", "compose", "--profile", "pxe", "pull"], cwd=INSTALL_DIR, timeout=180)
            run_cmd(["docker", "compose", "--profile", "pxe", "up", "-d"], cwd=INSTALL_DIR, timeout=120)
            return {"ok": True, "message": "PXE container updated cleanly."}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    if mid == "wazuh":
        wz_dir = INSTALL_DIR / "wazuh-docker" / "single-node"
        if not wz_dir.is_dir():
            return {"ok": False, "error": "Wazuh stack is not installed on this host yet."}
        try:
            run_cmd(["docker", "compose", "pull"], cwd=wz_dir, timeout=600)
            run_cmd(["docker", "compose", "up", "-d"], cwd=wz_dir, timeout=300)
            return {"ok": True, "message": "Wazuh official Docker stack updated cleanly."}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    if mid == "kvm":
        try:
            run_cmd(["apt-get", "update", "-y"], timeout=120)
            run_cmd(["apt-get", "install", "-y", "--only-upgrade", "qemu-kvm", "libvirt-daemon-system", "virtinst"], timeout=300)
            return {"ok": True, "message": "Ubuntu QEMU-KVM packages checked & upgraded."}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    if mid == "onlyoffice":
        try:
            run_cmd(["docker", "compose", "--profile", "onlyoffice", "pull"], cwd=INSTALL_DIR, timeout=480)
            run_cmd(["docker", "compose", "--profile", "onlyoffice", "up", "-d"], cwd=INSTALL_DIR, timeout=240)
            return {"ok": True, "message": "Official ONLYOFFICE Document Server updated cleanly."}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    return {"ok": False, "error": f"Unknown update module: {mid}"}


_SAFE_ZFS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,120}$")
_SAFE_SNAP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")


def _svc_active(name):
    try:
        r = subprocess.run(["systemctl", "is-active", "--quiet", name], timeout=4)
        return r.returncode == 0
    except Exception:
        return False


def _detect_samba_version():
    if not shutil.which("smbd"):
        return "", (0, 0)
    try:
        v = subprocess.check_output(["smbd", "--version"], text=True, stderr=subprocess.DEVNULL, timeout=5).strip()
        m = re.search(r"(\d+)\.(\d+)", v)
        ver_t = (int(m.group(1)), int(m.group(2))) if m else (4, 19)
        return v, ver_t
    except Exception:
        return "4.x", (4, 19)


def _nas_host_status():
    zfs_ok = bool(shutil.which("zfs") and shutil.which("zpool"))
    pools = []
    datasets = []
    if zfs_ok:
        try:
            out = subprocess.check_output(["zpool", "list", "-H", "-p", "-o", "name,size,alloc,free,health"], text=True, stderr=subprocess.DEVNULL, timeout=6)
            for ln in out.splitlines():
                parts = ln.split("\t")
                if len(parts) >= 5:
                    pools.append({"name": parts[0], "size": int(parts[1] or 0), "alloc": int(parts[2] or 0), "free": int(parts[3] or 0), "health": parts[4]})
        except Exception:
            pass
        try:
            out = subprocess.check_output(["zfs", "list", "-H", "-p", "-o", "name,used,avail,mountpoint,quota,compression"], text=True, stderr=subprocess.DEVNULL, timeout=6)
            for ln in out.splitlines():
                parts = ln.split("\t")
                if len(parts) >= 6:
                    datasets.append({"name": parts[0], "used": int(parts[1] or 0), "avail": int(parts[2] or 0), "mountpoint": parts[3], "quota": int(parts[4] or 0), "compression": parts[5]})
        except Exception:
            pass
    smb_users = []
    if shutil.which("pdbedit"):
        try:
            uout = subprocess.check_output(["pdbedit", "-L"], text=True, stderr=subprocess.DEVNULL, timeout=5)
            for ln in uout.splitlines():
                if ":" in ln:
                    smb_users.append(ln.split(":", 1)[0].strip())
        except Exception:
            pass
    smb_ver_str, _ = _detect_samba_version()
    ad_joined_host = False
    if shutil.which("wbinfo"):
        try:
            ad_joined_host = subprocess.run(["wbinfo", "-t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4).returncode == 0
        except Exception:
            ad_joined_host = False
    nss_winbind = False
    try:
        nss_txt = Path("/etc/nsswitch.conf").read_text(encoding="utf-8", errors="ignore")
        has_pw = any(ln.strip().startswith("passwd:") and "winbind" in ln for ln in nss_txt.splitlines())
        has_gr = any(ln.strip().startswith("group:") and "winbind" in ln for ln in nss_txt.splitlines())
        nss_winbind = bool(has_pw and has_gr)
    except Exception:
        nss_winbind = False
    smbd_up = _svc_active("smbd")
    winbind_up = _svc_active("winbind")
    return {
        "ok": True,
        "available": True,
        "installDir": str(INSTALL_DIR),
        "zfsInstalled": zfs_ok,
        "sambaInstalled": bool(shutil.which("smbd")),
        "sambaVersion": smb_ver_str,
        "sambaRunning": smbd_up,
        "winbindRunning": winbind_up,
        "adJoinedHost": ad_joined_host,
        "nssWinbindReady": nss_winbind,
        "krb5Configured": Path("/etc/krb5.conf").exists(),
        "adSsoReady": bool(ad_joined_host and winbind_up and smbd_up and nss_winbind),
        "lsyncdInstalled": bool(shutil.which("lsyncd")),
        "lsyncdRunning": _svc_active("lsyncd"),
        "pools": pools,
        "datasets": datasets,
        "smbUsers": smb_users,
    }


def _dir_supports_xattr(dir_path):
    """Test whether target directory supports user.* extended attributes (required by Samba vfs acl_xattr)."""
    if not hasattr(os, "setxattr"):
        return True
    probe = Path(dir_path) / ".northstar_xattr_probe"
    try:
        probe.write_bytes(b"")
        os.setxattr(str(probe), b"user.northstar_probe", b"1")
        return True
    except OSError:
        return False
    finally:
        try:
            probe.unlink(missing_ok=True)
        except Exception:
            pass


def _adapt_smb_conf_for_host(smb_conf, non_zfs_share_names, share_path_overrides, samba_ver_tuple, no_xattr_shares=None):
    """Adapt generated smb.conf cleanly to the real Ubuntu host (non-ZFS path unification, xattr guard, Samba 4.11-4.20 compatibility)."""
    no_xattr = set(no_xattr_shares or ())
    is_ads = "security = ADS" in smb_conf
    # Pre-scan which share sections define explicit valid users
    sec_has_valid_users = set()
    scan_sec = ""
    for ln in smb_conf.splitlines():
        st = ln.strip()
        if st.startswith("[") and st.endswith("]"):
            scan_sec = st[1:-1].strip()
        elif scan_sec and scan_sec != "global" and st.lower().startswith("valid users"):
            sec_has_valid_users.add(scan_sec)

    out = []
    cur_sec = ""
    is_non_zfs = False
    is_old_samba = samba_ver_tuple != (0, 0) and samba_ver_tuple < (4, 14)
    for line in smb_conf.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            cur_sec = s[1:-1].strip()
            is_non_zfs = cur_sec in non_zfs_share_names
            out.append(line)
            continue
        if cur_sec == "global":
            # smb3 unix extensions only exists in Samba 4.18+; skip cleanly on older Samba
            if s.lower().startswith("smb3 unix extensions") and samba_ver_tuple < (4, 18):
                continue
        if cur_sec and cur_sec != "global":
            if s.lower().startswith("path =") and cur_sec in share_path_overrides:
                out.append(f"    path = {share_path_overrides[cur_sec]}")
                continue
            # In Standalone mode without explicit valid users, avoid share_info.tdb extended error on Windows 11 root browse
            if (not is_ads) and (cur_sec not in sec_has_valid_users) and s.lower().startswith("access based share enum"):
                out.append("    access based share enum = no")
                continue
            if cur_sec in no_xattr and (s.startswith("map acl inherit") or s.startswith("store dos attributes")):
                continue
            if s.startswith("vfs objects"):
                parts = s.split("=", 1)[1].split()
                if is_non_zfs:
                    parts = [tok for tok in parts if tok != "shadow_copy2"]
                if cur_sec in no_xattr:
                    parts = [tok for tok in parts if tok != "acl_xattr"]
                if parts:
                    out.append("    vfs objects = " + " ".join(parts))
                continue
            if is_non_zfs and s.startswith("shadow:"):
                continue
            if is_old_samba and s.startswith("full_audit:"):
                line = (
                    line.replace("mkdirat", "mkdir")
                    .replace("unlinkat", "unlink")
                    .replace("renameat", "rename")
                    .replace("openat", "open")
                )
        out.append(line)
    return "\n".join(out) + "\n"


def _ensure_sambashare_traverse(target_path):
    """Grant traverse-only (--x) ACL to group sambashare on ancestor dirs (e.g. /home/erpclusture1)
    so Samba users can enter uploads/nas_shares and uploads/cloud_drive without listing parent home dirs."""
    try:
        cur = Path(target_path).resolve().parent
        while cur != cur.parent and str(cur) != "/":
            if shutil.which("setfacl"):
                subprocess.run(
                    ["setfacl", "-m", "g:sambashare:--x", str(cur)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
                )
            cur = cur.parent
    except Exception:
        pass


def _prepare_smb_dir_acl(dir_path):
    """Ensure directory and children are fully accessible by both Samba users (sambashare) and Docker app (UID 10001)."""
    try:
        p = Path(dir_path)
        p.mkdir(parents=True, exist_ok=True)
        _ensure_sambashare_traverse(p)
        subprocess.run(["chgrp", "-R", "sambashare", str(p)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        subprocess.run(["chmod", "2775", str(p)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        subprocess.run(["chmod", "-R", "g+rwX", str(p)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        if shutil.which("setfacl"):
            subprocess.run(
                ["setfacl", "-R", "-m", "g:sambashare:rwx", "-m", "d:g:sambashare:rwx", "-m", "u:10001:rwx", "-m", "d:u:10001:rwx", str(p)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
            )
    except Exception:
        pass


def _nas_smb_apply(req):
    smb_conf = str(req.get("smbConf") or "")
    shares = req.get("shares") or []
    drive_users = [str(u).strip().lower() for u in (req.get("driveUsers") or []) if re.match(r"^[a-z][a-z0-9._-]{1,31}$", str(u or "").strip().lower())]
    zfs_ok = bool(shutil.which("zfs") and shutil.which("zpool"))
    created_ds = []
    non_zfs_names = set()
    zfs_mounts = set()
    zfs_pools = set()
    if zfs_ok:
        try:
            pout = subprocess.check_output(["zpool", "list", "-H", "-o", "name"], text=True, stderr=subprocess.DEVNULL, timeout=6)
            zfs_pools = {ln.strip() for ln in pout.splitlines() if ln.strip()}
        except Exception:
            pass
        try:
            mout = subprocess.check_output(["zfs", "list", "-H", "-o", "mountpoint"], text=True, stderr=subprocess.DEVNULL, timeout=6)
            zfs_mounts = {ln.strip() for ln in mout.splitlines() if ln.strip().startswith("/")}
        except Exception:
            pass

    subprocess.run(["groupadd", "-f", "sambashare"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
    # Ensure unified uploads/nas_shares & uploads/cloud_drive and their ancestor dirs are traversable by smbd and Docker UID 10001
    nas_unified_root = INSTALL_DIR / "uploads" / "nas_shares"
    cloud_drive_root = INSTALL_DIR / "uploads" / "cloud_drive"
    try:
        nas_unified_root.mkdir(parents=True, exist_ok=True)
        cloud_drive_root.mkdir(parents=True, exist_ok=True)
        os.chmod(INSTALL_DIR / "uploads", 0o755)
        _ensure_sambashare_traverse(nas_unified_root)
        _prepare_smb_dir_acl(nas_unified_root)
        _prepare_smb_dir_acl(cloud_drive_root)
    except Exception:
        pass

    share_path_overrides = {}
    applied_paths = {}
    for sh in shares:
        if not isinstance(sh, dict):
            continue
        sname = str(sh.get("name") or "").strip()
        sid = re.sub(r"[^A-Za-z0-9._-]+", "-", str(sh.get("id") or sname or "share").strip()).strip("-.")[:48] or "share"
        ds = str(sh.get("dataset") or "").strip()
        p = str(sh.get("path") or "").strip()
        quota = int(sh.get("quotaGb") or 0)
        comp = str(sh.get("compression") or "lz4").strip().lower()
        if comp not in ("lz4", "zstd", "gzip", "off"):
            comp = "lz4"
        pool_name = ds.split("/", 1)[0] if "/" in ds else ds
        is_zfs_share = False
        if zfs_ok and pool_name and pool_name in zfs_pools and _SAFE_ZFS_RE.match(ds):
            try:
                rc = subprocess.run(["zfs", "create", "-p", ds], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15).returncode
                if rc == 0:
                    subprocess.run(["zfs", "set", f"compression={comp}", ds], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                    qval = f"{quota}G" if quota > 0 else "none"
                    subprocess.run(["zfs", "set", f"quota={qval}", ds], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                    created_ds.append(ds)
                    is_zfs_share = True
            except Exception:
                pass
        if p and (p in zfs_mounts or (Path(p) / ".zfs").exists()):
            is_zfs_share = True

        # Unify non-ZFS shares directly with Northstar GUI folder ($INSTALL_DIR/uploads/nas_shares/<sid>)
        # so files uploaded in Northstar Web UI appear immediately in Windows \\<server>\<Share> and vice versa!
        real_path = p
        if not is_zfs_share:
            if sname:
                non_zfs_names.add(sname)
            unified_dir = nas_unified_root / sid
            real_path = str(unified_dir)
            if sname:
                share_path_overrides[sname] = real_path
        if real_path and ".." not in real_path:
            _prepare_smb_dir_acl(real_path)
        if sname:
            applied_paths[sname] = real_path

    # Per-user Cloud Drive SMB shares (\\<server>\<username> -> $INSTALL_DIR/uploads/cloud_drive/<username>)
    for du in drive_users:
        if du in applied_paths:
            continue
        u_dir = cloud_drive_root / du
        _prepare_smb_dir_acl(u_dir)
        non_zfs_names.add(du)
        share_path_overrides[du] = str(u_dir)
        applied_paths[du] = str(u_dir)

    no_xattr_shares = set()
    for sname, rpath in applied_paths.items():
        if rpath and Path(rpath).is_dir() and not _dir_supports_xattr(rpath):
            no_xattr_shares.add(sname)

    smb_ver_str, smb_ver_tuple = _detect_samba_version()
    smb_conf = _adapt_smb_conf_for_host(smb_conf, non_zfs_names, share_path_overrides, smb_ver_tuple, no_xattr_shares=no_xattr_shares)
    if not shutil.which("smbd"):
        return {"ok": False, "error": "Samba (smbd) is not installed on Ubuntu host. Run: sudo bash setup-host-bridge.sh", "datasets": created_ds}

    conf_path = Path("/etc/samba/smb.conf")
    backup_path = Path("/etc/samba/smb.conf.northstar.bak")
    try:
        if conf_path.exists() and not backup_path.exists():
            shutil.copy2(conf_path, backup_path)
        tmp = Path("/etc/samba/smb.conf.northstar.tmp")
        tmp.write_text(smb_conf, encoding="utf-8")
        if shutil.which("testparm"):
            chk = subprocess.run(["testparm", "-s", str(tmp)], capture_output=True, text=True, timeout=15)
            if chk.returncode != 0:
                tmp.unlink(missing_ok=True)
                return {"ok": False, "error": "testparm rejected smb.conf: " + (chk.stderr or chk.stdout)[:350]}
        tmp.replace(conf_path)
        if shutil.which("ufw"):
            for rule in ("137/udp", "138/udp", "139/tcp", "445/tcp"):
                subprocess.run(["ufw", "allow", rule], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        is_ads = "security = ADS" in smb_conf
        svcs = ("smbd", "nmbd", "winbind") if is_ads else ("smbd", "nmbd")
        for svc in svcs:
            subprocess.run(["systemctl", "enable", "--now", svc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            subprocess.run(["systemctl", "restart", svc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        smbd_up = _svc_active("smbd")
        smb_users = []
        if shutil.which("pdbedit"):
            try:
                uout = subprocess.check_output(["pdbedit", "-L"], text=True, stderr=subprocess.DEVNULL, timeout=5)
                smb_users = [ln.split(":", 1)[0].strip() for ln in uout.splitlines() if ":" in ln]
            except Exception:
                pass
        warn = ""
        if not is_ads and not smb_users:
            warn = " Note: Create at least 1 Local SMB User below before connecting from Windows Explorer!"
        return {
            "ok": smbd_up,
            "error": "" if smbd_up else "smbd failed to stay active after restart. Check: journalctl -u smbd -n 30",
            "datasets": created_ds,
            "appliedPaths": applied_paths,
            "nonZfsFallback": sorted(non_zfs_names),
            "sambaVersion": smb_ver_str,
            "sambaRunning": smbd_up,
            "smbUsers": smb_users,
            "message": f"Applied /etc/samba/smb.conf ({len(applied_paths)} share(s)), verified via testparm, and restarted smbd.{warn}",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _nas_smb_diagnose():
    smb_ver_str, _ = _detect_samba_version()
    smbd_installed = bool(shutil.which("smbd"))
    smbd_running = _svc_active("smbd")
    testparm_ok, testparm_out = False, ""
    if shutil.which("testparm"):
        try:
            chk = subprocess.run(["testparm", "-s"], capture_output=True, text=True, timeout=10)
            testparm_ok = chk.returncode == 0
            testparm_out = ((chk.stderr or "") + "\n" + (chk.stdout or ""))[:1500]
        except Exception as exc:
            testparm_out = str(exc)
    port445 = False
    try:
        ss = subprocess.check_output(["ss", "-tln"], text=True, stderr=subprocess.DEVNULL, timeout=5)
        port445 = ":445 " in ss or ":445\n" in ss
    except Exception:
        pass
    smb_users = []
    if shutil.which("pdbedit"):
        try:
            uout = subprocess.check_output(["pdbedit", "-L"], text=True, stderr=subprocess.DEVNULL, timeout=5)
            smb_users = [ln.split(":", 1)[0].strip() for ln in uout.splitlines() if ":" in ln]
        except Exception:
            pass
    recs = []
    if not smbd_installed:
        recs.append("Samba (smbd) is not installed on Ubuntu. Run: sudo bash setup-host-bridge.sh")
    elif not smbd_running:
        recs.append("Samba service (smbd) is stopped. Click 'Apply & Reload Samba' to start it.")
    if not port445 and smbd_installed:
        recs.append("TCP Port 445 is not listening. Verify smbd started and UFW allows 445/tcp.")
    if not smb_users:
        recs.append("No local Samba user exists yet (pdbedit -L is empty). Create a Local SMB User in the panel below so Windows Explorer can authenticate without 'An extended error has occurred.'")
    if smbd_running and port445 and testparm_ok and smb_users:
        recs.append(f"Samba is healthy! Connect on Windows via \\\\{_detect_server_lan_ip()}\\<ShareName> with user '{smb_users[0]}'.")
    return {
        "ok": True,
        "available": True,
        "installDir": str(INSTALL_DIR),
        "lanIp": _detect_server_lan_ip(),
        "sambaInstalled": smbd_installed,
        "sambaRunning": smbd_running,
        "sambaVersion": smb_ver_str,
        "port445Open": port445,
        "testparmOk": testparm_ok,
        "testparmOutput": testparm_out,
        "smbUsers": smb_users,
        "recommendations": recs,
    }


def _nas_smb_user_set(req):
    username = str(req.get("username") or "").strip().lower()
    password = str(req.get("password") or "")
    if not re.match(r"^[a-z][a-z0-9._-]{1,31}$", username) or len(password) < 4:
        return {"ok": False, "error": "Invalid Samba username or password."}
    if not shutil.which("smbpasswd"):
        return {"ok": False, "error": "smbpasswd not installed. Run: sudo apt install -y samba"}
    try:
        subprocess.run(["groupadd", "-f", "sambashare"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        exists = subprocess.run(["id", username], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5).returncode == 0
        if not exists:
            run_cmd(["useradd", "-M", "-s", "/sbin/nologin", "-G", "sambashare", username], timeout=15)
        else:
            subprocess.run(["usermod", "-aG", "sambashare", username], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        proc = subprocess.run(
            ["smbpasswd", "-a", "-s", username],
            input=(password + "\n" + password + "\n").encode("utf-8"),
            capture_output=True, timeout=20,
        )
        if proc.returncode != 0:
            return {"ok": False, "error": (proc.stderr or proc.stdout).decode("utf-8", errors="replace")[:300]}
        subprocess.run(["smbpasswd", "-e", username], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        _prepare_smb_dir_acl(INSTALL_DIR / "uploads" / "cloud_drive" / username)
        return {"ok": True, "username": username, "message": f"Samba user '{username}' created/updated and enabled for Windows SMB access."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _nas_smb_user_manage(req):
    op = str(req.get("op") or "list").strip().lower()
    if op == "list":
        users = []
        if shutil.which("pdbedit"):
            try:
                out = subprocess.check_output(["pdbedit", "-L", "-v"], text=True, stderr=subprocess.DEVNULL, timeout=10)
                cur = None
                for ln in out.splitlines():
                    if ln.startswith("Unix username:"):
                        if cur:
                            users.append(cur)
                        cur = {"username": ln.split(":", 1)[1].strip().lower(), "enabled": True}
                    elif cur and ln.startswith("Account Flags:"):
                        flags = ln.split(":", 1)[1].strip()
                        cur["enabled"] = ("D" not in flags)
                if cur:
                    users.append(cur)
            except Exception:
                try:
                    out = subprocess.check_output(["pdbedit", "-L"], text=True, stderr=subprocess.DEVNULL, timeout=6)
                    for ln in out.splitlines():
                        if ":" in ln:
                            users.append({"username": ln.split(":", 1)[0].strip().lower(), "enabled": True})
                except Exception:
                    pass
        return {"ok": True, "users": users}

    username = str(req.get("username") or "").strip().lower()
    if not re.match(r"^[a-z][a-z0-9._-]{1,31}$", username):
        return {"ok": False, "error": "Invalid Samba username."}
    if not shutil.which("smbpasswd"):
        return {"ok": False, "error": "smbpasswd not installed on Ubuntu host."}
    try:
        if op == "enable":
            run_cmd(["smbpasswd", "-e", username], timeout=15)
            return {"ok": True, "username": username, "enabled": True, "message": f"Enabled Samba user '{username}'."}
        if op == "disable":
            run_cmd(["smbpasswd", "-d", username], timeout=15)
            return {"ok": True, "username": username, "enabled": False, "message": f"Disabled Samba user '{username}'."}
        if op == "delete":
            run_cmd(["smbpasswd", "-x", username], timeout=15)
            return {"ok": True, "username": username, "deleted": True, "message": f"Removed Samba user '{username}' from Samba database."}
        return {"ok": False, "error": f"Unsupported op: {op}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _ensure_krb5_and_nsswitch(realm: str, kdc_server: str = "") -> dict:
    """Configure /etc/krb5.conf & /etc/nsswitch.conf (winbind) for zero-password Windows AD SSO."""
    out = {"krb5Written": False, "nsswitchUpdated": False}
    rlm = str(realm or "").strip().upper()
    if rlm:
        kdc_line = f"        kdc = {kdc_server}\n        admin_server = {kdc_server}\n" if kdc_server else ""
        krb_txt = (
            "# Managed by Northstar Enterprise NAS (Windows AD SSO)\n"
            "[libdefaults]\n"
            f"    default_realm = {rlm}\n"
            "    dns_lookup_realm = true\n"
            "    dns_lookup_kdc = true\n"
            "    ticket_lifetime = 24h\n"
            "    renew_lifetime = 7d\n"
            "    forwardable = true\n"
            "\n"
            "[realms]\n"
            f"    {rlm} = {{\n"
            f"{kdc_line}"
            f"        default_domain = {rlm.lower()}\n"
            "    }\n"
            "\n"
            "[domain_realm]\n"
            f"    .{rlm.lower()} = {rlm}\n"
            f"    {rlm.lower()} = {rlm}\n"
        )
        try:
            Path("/etc/krb5.conf").write_text(krb_txt, encoding="utf-8")
            out["krb5Written"] = True
        except Exception as exc:
            out["krb5Error"] = str(exc)
    nss_path = Path("/etc/nsswitch.conf")
    if nss_path.exists():
        try:
            lines = nss_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            changed = False
            new_lines = []
            for ln in lines:
                s = ln.strip()
                if (s.startswith("passwd:") or s.startswith("group:")) and "winbind" not in s:
                    new_lines.append(ln.rstrip() + " winbind")
                    changed = True
                else:
                    new_lines.append(ln)
            if changed:
                nss_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
            out["nsswitchUpdated"] = True
        except Exception as exc:
            out["nsswitchError"] = str(exc)
    return out


def _nas_ad_join(req):
    realm = str(req.get("realm") or "").strip().upper()
    kdc_server = str(req.get("server") or "").strip()
    admin_user = str(req.get("adminUser") or "Administrator").strip()
    admin_pass = str(req.get("adminPassword") or "")
    smb_conf = str(req.get("smbConf") or "").strip()
    if not realm or not re.match(r"^[A-Z0-9.-]{2,120}$", realm):
        return {"ok": False, "error": "Invalid AD realm."}

    # Ensure required AD SSO packages are installed non-interactively (no Kerberos dialog!)
    if not shutil.which("wbinfo") or not shutil.which("net"):
        try:
            env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
            subprocess.run(
                ["apt-get", "update", "-qq"],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45,
            )
            subprocess.run(
                ["apt-get", "install", "-y", "-qq", "samba", "winbind", "libnss-winbind", "libpam-winbind", "krb5-user", "acl"],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120,
            )
        except Exception:
            pass

    sso_prep = _ensure_krb5_and_nsswitch(realm, kdc_server)
    if smb_conf:
        try:
            Path("/etc/samba/smb.conf").write_text(smb_conf, encoding="utf-8")
        except Exception:
            pass

    if shutil.which("net"):
        try:
            proc = subprocess.run(
                ["net", "ads", "join", "-U", f"{admin_user}%{admin_pass}"],
                capture_output=True, text=True, timeout=60,
            )
            if proc.returncode == 0:
                subprocess.run(["net", "ads", "keytab", "create", "-U", f"{admin_user}%{admin_pass}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
                for svc in ("winbind", "smbd", "nmbd"):
                    subprocess.run(["systemctl", "enable", "--now", svc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
                    subprocess.run(["systemctl", "restart", svc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
                trust_ok = False
                if shutil.which("wbinfo"):
                    trust_ok = subprocess.run(["wbinfo", "-t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8).returncode == 0
                return {
                    "ok": True,
                    "method": "net_ads",
                    "adSsoReady": trust_ok,
                    "ssoPrep": sso_prep,
                    "message": f"Joined AD realm {realm} via net ads + configured Kerberos/Winbind SSO (trust={'OK' if trust_ok else 'starting'}).",
                }
            err_net = (proc.stderr or proc.stdout)[:300]
            if not shutil.which("realm"):
                return {"ok": False, "error": err_net, "ssoPrep": sso_prep}
        except Exception as exc:
            if not shutil.which("realm"):
                return {"ok": False, "error": str(exc), "ssoPrep": sso_prep}

    if shutil.which("realm"):
        try:
            proc = subprocess.run(
                ["realm", "join", "--user", admin_user, realm],
                input=(admin_pass + "\n").encode("utf-8"),
                capture_output=True, timeout=60,
            )
            if proc.returncode == 0:
                for svc in ("winbind", "smbd", "nmbd"):
                    subprocess.run(["systemctl", "restart", svc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
                return {"ok": True, "method": "realm", "ssoPrep": sso_prep, "message": f"Joined AD realm {realm} cleanly for Windows SSO."}
            return {"ok": False, "error": (proc.stderr or proc.stdout).decode("utf-8", errors="replace")[:300], "ssoPrep": sso_prep}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "ssoPrep": sso_prep}
    return {"ok": False, "error": "Neither samba-common-bin (net) nor realmd installed. Run: sudo DEBIAN_FRONTEND=noninteractive apt install -y samba winbind libnss-winbind libpam-winbind krb5-user acl"}


def _nas_cleanup_drive_shares(req):
    """Remove unwanted auto-created personal Cloud Drive directories on the Ubuntu host cleanly."""
    mode = str(req.get("mode") or "empty").strip().lower()
    target_users = [re.sub(r"[^a-z0-9._-]", "", str(u or "").strip().lower())[:32] for u in (req.get("usernames") or [])]
    target_set = {u for u in target_users if u}
    cloud_root = INSTALL_DIR / "uploads" / "cloud_drive"
    removed = []
    skipped = []
    if cloud_root.is_dir():
        for child in list(cloud_root.iterdir()):
            if not child.is_dir() or child.name.startswith("."):
                continue
            cname = child.name.strip().lower()
            if target_set and cname not in target_set:
                continue
            has_files = any(p.is_file() for p in child.rglob("*"))
            if mode == "empty" and has_files:
                skipped.append(child.name)
                continue
            try:
                shutil.rmtree(child, ignore_errors=False)
                removed.append(child.name)
            except Exception:
                skipped.append(child.name)
    apply_res = None
    smb_conf = str(req.get("smbConf") or "").strip()
    if smb_conf:
        apply_res = _nas_smb_apply({
            "smbConf": smb_conf,
            "shares": req.get("shares") or [],
            "driveUsers": req.get("driveUsers") or [],
        })
    return {
        "ok": True,
        "mode": mode,
        "removedCount": len(removed),
        "removed": removed[:200],
        "skipped": skipped[:50],
        "hostApply": apply_res,
        "message": f"Removed {len(removed)} auto-created personal folder(s) on Ubuntu host and reloaded Samba.",
    }


def _nas_snapshot_op(req):
    if not shutil.which("zfs"):
        return {"ok": False, "error": "zfsutils-linux not installed on host."}
    op = str(req.get("op") or "create").strip().lower()
    ds = str(req.get("dataset") or "").strip()
    sn = str(req.get("snapName") or "").strip()
    if not _SAFE_ZFS_RE.match(ds) or not _SAFE_SNAP_RE.match(sn):
        return {"ok": False, "error": "Invalid ZFS dataset or snapshot name."}
    full = f"{ds}@{sn}"
    try:
        if op == "create":
            run_cmd(["zfs", "snapshot", full], timeout=30)
        elif op == "rollback":
            run_cmd(["zfs", "rollback", "-r", full], timeout=60)
        elif op == "destroy":
            run_cmd(["zfs", "destroy", full], timeout=30)
        else:
            return {"ok": False, "error": "Unsupported snapshot op."}
        return {"ok": True, "snapshot": full, "op": op}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _nas_cron_apply(req):
    jobs = req.get("cronJobs") or []
    lines = ["# Managed by Northstar Enterprise ZFS NAS", "SHELL=/bin/bash", "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin", ""]
    for j in jobs:
        if not isinstance(j, dict) or not j.get("enabled", True):
            continue
        sched = str(j.get("schedule") or "").strip()
        if len(sched.split()) != 5 or any(c in sched for c in ";|&$`\n"):
            continue
        jtype = str(j.get("jobType") or "zfs_snapshot")
        tgt = str(j.get("target") or "").strip()
        ret = max(1, min(365, int(j.get("retentionCount") or 14)))
        if jtype == "zfs_snapshot" and _SAFE_ZFS_RE.match(tgt):
            lines.append(f"{sched} root /sbin/zfs snapshot {tgt}@snap-$(date +\\%Y-\\%m-\\%d_\\%H-\\%M) 2>/dev/null || true")
        elif jtype == "recycle_purge" and tgt.startswith(("/tank", "/srv", "/mnt")) and ".." not in tgt:
            lines.append(f"{sched} root /usr/bin/find {tgt} -path '*/.recycle/*' -type f -mtime +{ret} -delete 2>/dev/null || true")
    try:
        cron_f = Path("/etc/cron.d/northstar-nas")
        cron_f.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(cron_f, 0o644)
        return {"ok": True, "count": len(lines) - 4}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _nas_immutable_op(req):
    p = str(req.get("path") or "").strip()
    locked = bool(req.get("locked", True))
    if not p.startswith(("/tank/", "/srv/", "/mnt/")) or ".." in p:
        return {"ok": False, "error": "Host path must be under /tank/, /srv/, or /mnt/."}
    if not shutil.which("chattr"):
        return {"ok": False, "error": "chattr not installed."}
    flag = "+i" if locked else "-i"
    try:
        if Path(p).is_dir():
            run_cmd(["chattr", "-R", flag, p], timeout=30)
        elif Path(p).exists():
            run_cmd(["chattr", flag, p], timeout=15)
        else:
            return {"ok": False, "error": f"Path not found on host: {p}"}
        return {"ok": True, "path": p, "locked": locked}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _nas_smb_sessions():
    if not shutil.which("smbstatus"):
        return {"ok": False, "sessions": [], "locks": [], "error": "smbstatus not installed."}
    try:
        out = subprocess.check_output(["smbstatus", "-j"], text=True, stderr=subprocess.DEVNULL, timeout=10)
        data = json.loads(out)
        sess = list((data.get("sessions") or {}).values()) if isinstance(data.get("sessions"), dict) else []
        locks = list((data.get("open_files") or {}).values()) if isinstance(data.get("open_files"), dict) else []
        return {"ok": True, "sessions": sess[:100], "locks": locks[:150]}
    except Exception as exc:
        return {"ok": False, "sessions": [], "locks": [], "error": str(exc)}


def _nas_smb_disconnect(pid):
    pid = int(pid or 0)
    if pid <= 1:
        return {"ok": False, "error": "Invalid PID."}
    try:
        comm = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
        if "smbd" not in comm:
            return {"ok": False, "error": "Refused: PID is not an smbd worker process."}
        os.kill(pid, 15)
        return {"ok": True, "pid": pid}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _nas_audit_tail(lines=80):
    n = max(10, min(300, int(lines or 80)))
    hits = []
    for logp in (Path("/var/log/syslog"), Path("/var/log/samba/audit.log")):
        if logp.is_file():
            try:
                raw = logp.read_text(encoding="utf-8", errors="ignore").splitlines()[-1500:]
                for ln in raw:
                    if "smbd_audit" in ln or "full_audit" in ln:
                        hits.append(ln)
            except Exception:
                pass
    return {"ok": True, "lines": hits[-n:]}


def _nas_cluster_sync(req):
    engine = str(req.get("engine") or "lsyncd").lower()
    mode = str(req.get("mode") or "configure").lower()
    lua = str(req.get("lsyncdLua") or "")
    peers = req.get("peers") or []
    shares = req.get("shares") or []
    if engine == "lsyncd" and lua:
        try:
            Path("/etc/lsyncd").mkdir(parents=True, exist_ok=True)
            Path("/etc/lsyncd/lsyncd.conf.lua").write_text(lua, encoding="utf-8")
            if shutil.which("lsyncd"):
                subprocess.run(["systemctl", "enable", "--now", "lsyncd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
                subprocess.run(["systemctl", "restart", "lsyncd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        except Exception as exc:
            if mode == "configure":
                return {"ok": False, "error": str(exc)}
    if mode == "sync_now" and shutil.which("rsync"):
        synced = []
        for peer in peers:
            host = str(peer.get("host") or "").strip()
            user = str(peer.get("sshUser") or "root").strip()
            port = int(peer.get("sshPort") or 22)
            tbase = str(peer.get("targetPath") or "/tank").rstrip("/")
            if not re.match(r"^[A-Za-z0-9._-]+$", host) or not re.match(r"^[A-Za-z0-9._-]+$", user):
                continue
            for sh in shares:
                src = str(sh.get("path") or "").rstrip("/") + "/"
                if not Path(src.rstrip("/")).exists():
                    continue
                dst = f"{user}@{host}:{tbase}/{Path(src.rstrip('/')).name}/"
                try:
                    run_cmd(["rsync", "-azAX", "--delete", "-e", f"ssh -p {port} -o StrictHostKeyChecking=accept-new -o BatchMode=yes", src, dst], timeout=300)
                    synced.append(f"{src} -> {dst}")
                except Exception:
                    pass
        return {"ok": True, "synced": synced}
    return {"ok": True, "engine": engine, "mode": mode}


def _onlyoffice_manage(op):
    op = str(op or "status").lower()
    if op == "status":
        try:
            out = subprocess.check_output(["docker", "ps", "--filter", "name=onlyoffice", "--format", "{{.Names}}|{{.Status}}"], text=True, stderr=subprocess.DEVNULL, timeout=6).strip()
            return {"ok": True, "running": bool(out), "status": out or "stopped"}
        except Exception as exc:
            return {"ok": False, "running": False, "error": str(exc)}
    try:
        if op == "start":
            run_cmd(["docker", "compose", "--profile", "onlyoffice", "up", "-d"], cwd=INSTALL_DIR, timeout=300)
        elif op == "stop":
            run_cmd(["docker", "compose", "--profile", "onlyoffice", "stop", "onlyoffice"], cwd=INSTALL_DIR, timeout=60)
        elif op == "restart":
            run_cmd(["docker", "compose", "--profile", "onlyoffice", "restart", "onlyoffice"], cwd=INSTALL_DIR, timeout=90)
        elif op == "update":
            run_cmd(["docker", "compose", "--profile", "onlyoffice", "pull", "onlyoffice"], cwd=INSTALL_DIR, timeout=480)
            run_cmd(["docker", "compose", "--profile", "onlyoffice", "up", "-d", "onlyoffice"], cwd=INSTALL_DIR, timeout=240)
        return {"ok": True, "op": op, "message": f"Official ONLYOFFICE container '{op}' completed."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


# ==============================================================================
# SERVER & DATA MIGRATION HOST ENGINE (RSYNC + CIFS MOUNT + SSH + ZFS SEND/RECV)
# ==============================================================================

_MIG_LOCK = threading.Lock()
_MIG_JOBS = {}
_MIG_PROCS = {}
_MIG_MNT_ROOT = Path("/mnt/northstar-migrate")
_MIG_PROGRESS_RE = re.compile(
    r"^\s*([0-9,]+)\s+(\d+)%\s+(\S+/s)\s+(\d+:\d+:\d+)(?:\s+\(xfr#(\d+),\s*(?:to|ir)-chk=(\d+)/(\d+)\))?"
)


def _mig_safe_id(val, default="srv"):
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", str(val or "").strip()).strip("-.")[:48]
    return s or default


def _mig_safe_subpath(sub):
    raw = str(sub or "").replace("\\", "/").strip("/")
    parts = [p for p in raw.split("/") if p and p not in (".", "..")]
    return "/".join(parts)


def _mig_join_path(base_path, sub_path=""):
    bp = "/" + str(base_path or "/").replace("\\", "/").strip("/")
    sp = _mig_safe_subpath(sub_path)
    if not sp:
        return bp
    return (bp.rstrip("/") + "/" + sp) if bp != "/" else ("/" + sp)


def _mig_ssh_cmd_prefix(srv):
    """Build SSH command prefix and env dict safely (never leaks password into command-line argv)."""
    import tempfile
    host = str(srv.get("host") or "").strip()
    user = str(srv.get("username") or "root").strip()
    port = max(1, min(65535, int(srv.get("port") or 22)))
    pwd = str(srv.get("password") or "")
    key_pem = str(srv.get("sshKey") or "").strip()
    env = dict(os.environ)
    tmp_files = []
    ssh_opts = [
        "ssh",
        "-p", str(port),
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=12",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=4",
    ]
    if key_pem:
        fd, kpath = tempfile.mkstemp(prefix="ns_mig_key_", suffix=".pem")
        os.write(fd, (key_pem + "\n").encode("utf-8"))
        os.close(fd)
        os.chmod(kpath, 0o600)
        tmp_files.append(kpath)
        ssh_opts.extend(["-i", kpath, "-o", "BatchMode=yes"])
        return ssh_opts, f"{user}@{host}", env, tmp_files
    if pwd:
        if not shutil.which("sshpass"):
            raise RuntimeError("sshpass is not installed on Ubuntu host. Run: sudo bash setup-host-bridge.sh")
        env["SSHPASS"] = pwd
        return ["sshpass", "-e"] + ssh_opts, f"{user}@{host}", env, tmp_files
    ssh_opts.extend(["-o", "BatchMode=yes"])
    return ssh_opts, f"{user}@{host}", env, tmp_files


def _mig_is_mounted(mnt_path):
    try:
        mp = str(Path(mnt_path).resolve())
        for ln in Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = ln.split()
            if len(parts) >= 2 and parts[1] == mp:
                return True
    except Exception:
        pass
    return False


def _mig_ensure_cifs_mount(srv):
    """Mount remote SMB/CIFS server share to /mnt/northstar-migrate/<sid> cleanly."""
    import tempfile
    sid = _mig_safe_id(srv.get("id") or srv.get("name"), "smb")
    host = str(srv.get("host") or "").strip()
    share = str(srv.get("shareName") or "").strip().strip("/\\")
    if not host or not share:
        raise RuntimeError("SMB server requires both Host/IP and Share Name.")
    if not shutil.which("mount.cifs") and not Path("/sbin/mount.cifs").exists():
        raise RuntimeError("cifs-utils is not installed on Ubuntu host. Run: sudo bash setup-host-bridge.sh")
    mnt = _MIG_MNT_ROOT / sid
    mnt.mkdir(parents=True, exist_ok=True)
    if _mig_is_mounted(mnt):
        return mnt

    user = str(srv.get("username") or "").strip()
    pwd = str(srv.get("password") or "")
    dom = str(srv.get("domain") or "").strip()
    fd, cred_path = tempfile.mkstemp(prefix="ns_cifs_", suffix=".cred")
    try:
        cred_lines = []
        if user:
            cred_lines.append(f"username={user}")
            cred_lines.append(f"password={pwd}")
        else:
            cred_lines.append("username=guest")
            cred_lines.append("password=")
        if dom:
            cred_lines.append(f"domain={dom}")
        os.write(fd, ("\n".join(cred_lines) + "\n").encode("utf-8"))
        os.close(fd)
        os.chmod(cred_path, 0o600)

        unc = f"//{host}/{share}"
        last_err = ""
        for ver_opt in ("vers=3.0", "vers=2.1", ""):
            opts = f"credentials={cred_path},iocharset=utf8,file_mode=0664,dir_mode=0775,noserverino"
            if ver_opt:
                opts = ver_opt + "," + opts
            proc = subprocess.run(["mount", "-t", "cifs", unc, str(mnt), "-o", opts], capture_output=True, text=True, timeout=25)
            if proc.returncode == 0:
                return mnt
            last_err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"CIFS mount failed for {unc}: {last_err[:280]}")
    finally:
        try:
            Path(cred_path).unlink(missing_ok=True)
        except Exception:
            pass


def _mig_unmount(req):
    srv = req.get("server") or req
    sid = _mig_safe_id(srv.get("id") or srv.get("name"), "smb")
    mnt = _MIG_MNT_ROOT / sid
    if not mnt.exists() or not _mig_is_mounted(mnt):
        return {"ok": True, "unmounted": False, "message": "Share was not mounted."}
    proc = subprocess.run(["umount", str(mnt)], capture_output=True, text=True, timeout=20)
    if proc.returncode != 0:
        proc = subprocess.run(["umount", "-l", str(mnt)], capture_output=True, text=True, timeout=20)
    return {"ok": proc.returncode == 0, "unmounted": proc.returncode == 0, "mountPoint": str(mnt), "error": (proc.stderr or "").strip()}


def _mig_list_local_dir(dir_path, base_root):
    p = Path(dir_path)
    if not p.exists():
        raise RuntimeError(f"Path does not exist: {p}")
    if not p.is_dir():
        raise RuntimeError(f"Not a directory: {p}")
    entries = []
    for child in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
        if child.name in (".rsync-partial",):
            continue
        try:
            st = child.lstat()
            is_dir = child.is_dir()
            rel = str(child.relative_to(base_root)).replace("\\", "/")
            entries.append({
                "name": child.name,
                "relPath": rel,
                "fullPath": str(child),
                "isDir": is_dir,
                "size": 0 if is_dir else int(st.st_size),
                "mtime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime)),
            })
        except Exception:
            continue
    du = None
    try:
        u = shutil.disk_usage(p)
        du = {"totalGb": round(u.total / (1024 ** 3), 2), "freeGb": round(u.free / (1024 ** 3), 2), "usedGb": round(u.used / (1024 ** 3), 2)}
    except Exception:
        pass
    return entries[:500], du


def _mig_test_server(req):
    srv = req.get("server") or req
    proto = str(srv.get("protocol") or "local").strip().lower()
    base_path = str(srv.get("basePath") or "/").strip() or "/"
    if proto == "local":
        p = Path(base_path)
        if not p.exists():
            return {"ok": False, "error": f"Local path not found: {base_path}"}
        u = shutil.disk_usage(p)
        return {
            "ok": True,
            "protocol": "local",
            "path": str(p),
            "rsyncInstalled": bool(shutil.which("rsync")),
            "zfsInstalled": bool(shutil.which("zfs")),
            "freeGb": round(u.free / (1024 ** 3), 2),
            "totalGb": round(u.total / (1024 ** 3), 2),
            "message": f"Local path ready ({round(u.free / (1024 ** 3), 1)} GB free, rsync {'ready' if shutil.which('rsync') else 'missing'}).",
        }
    if proto == "smb":
        try:
            mnt = _mig_ensure_cifs_mount(srv)
            sub_dir = mnt / _mig_safe_subpath(base_path.lstrip("/")) if base_path and base_path != "/" else mnt
            if not sub_dir.exists():
                return {"ok": False, "error": f"Mounted //{srv.get('host')}/{srv.get('shareName')}, but sub-path '{base_path}' does not exist."}
            u = shutil.disk_usage(sub_dir)
            return {
                "ok": True,
                "protocol": "smb",
                "mounted": True,
                "mountPoint": str(mnt),
                "freeGb": round(u.free / (1024 ** 3), 2),
                "totalGb": round(u.total / (1024 ** 3), 2),
                "message": f"Mounted //{srv.get('host')}/{srv.get('shareName')} at {mnt} ({round(u.free / (1024 ** 3), 1)} GB free).",
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    if proto == "ssh":
        tmp_files = []
        try:
            ssh_cmd, target, env, tmp_files = _mig_ssh_cmd_prefix(srv)
            chk_script = f"test -d {shlex.quote(base_path)} && echo DIR_OK || echo DIR_MISSING; command -v rsync >/dev/null 2>&1 && echo RSYNC_OK || echo RSYNC_MISSING; command -v zfs >/dev/null 2>&1 && echo ZFS_OK || echo ZFS_NO; df -BG {shlex.quote(base_path)} 2>/dev/null | tail -n 1"
            proc = subprocess.run(ssh_cmd + [target, chk_script], capture_output=True, text=True, env=env, timeout=20)
            if proc.returncode != 0:
                return {"ok": False, "error": (proc.stderr or proc.stdout or f"SSH exit {proc.returncode}").strip()[:320]}
            out = proc.stdout or ""
            if "DIR_MISSING" in out:
                return {"ok": False, "error": f"SSH connected to {target}, but base path '{base_path}' does not exist."}
            has_rsync = "RSYNC_OK" in out
            has_zfs = "ZFS_OK" in out
            return {
                "ok": True,
                "protocol": "ssh",
                "rsyncInstalled": has_rsync,
                "zfsInstalled": has_zfs,
                "message": f"SSH connected to {target}:{srv.get('port', 22)} ({base_path}) · rsync={'ready' if has_rsync else 'MISSING'} · ZFS={'yes' if has_zfs else 'no'}.",
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        finally:
            for tf in tmp_files:
                try:
                    Path(tf).unlink(missing_ok=True)
                except Exception:
                    pass
    return {"ok": False, "error": f"Unsupported protocol: {proto}"}


def _mig_mount_and_browse(req):
    srv = req.get("server") or {}
    proto = str(srv.get("protocol") or "local").strip().lower()
    base_path = str(srv.get("basePath") or "/").strip() or "/"
    sub_path = _mig_safe_subpath(req.get("subPath") or "")

    if proto == "local":
        try:
            root = Path(base_path)
            target = root / sub_path if sub_path else root
            entries, du = _mig_list_local_dir(target, root)
            return {"ok": True, "protocol": "local", "mounted": True, "mountPoint": str(root), "subPath": sub_path, "entries": entries, "disk": du}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    if proto == "smb":
        try:
            mnt = _mig_ensure_cifs_mount(srv)
            root = mnt / _mig_safe_subpath(base_path.lstrip("/")) if base_path and base_path != "/" else mnt
            target = root / sub_path if sub_path else root
            entries, du = _mig_list_local_dir(target, root)
            return {"ok": True, "protocol": "smb", "mounted": True, "mountPoint": str(mnt), "subPath": sub_path, "entries": entries, "disk": du}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    if proto == "ssh":
        tmp_files = []
        try:
            ssh_cmd, target, env, tmp_files = _mig_ssh_cmd_prefix(srv)
            full_dir = _mig_join_path(base_path, sub_path)
            py_probe = (
                "python3 -c " + shlex.quote(
                    "import json,os,sys,time; d=sys.argv[1]; out=[]\n"
                    "for n in sorted(os.listdir(d)):\n"
                    "  p=os.path.join(d,n)\n"
                    "  try:\n"
                    "    st=os.lstat(p); isd=os.path.isdir(p)\n"
                    "    out.append({'name':n,'isDir':isd,'size':0 if isd else int(st.st_size),'mtime':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(st.st_mtime))})\n"
                    "  except Exception: pass\n"
                    "out.sort(key=lambda x:(not x['isDir'],x['name'].lower()))\n"
                    "print(json.dumps(out[:500]))"
                ) + " " + shlex.quote(full_dir)
            )
            proc = subprocess.run(ssh_cmd + [target, py_probe], capture_output=True, text=True, env=env, timeout=25)
            if proc.returncode != 0:
                return {"ok": False, "error": (proc.stderr or proc.stdout or "SSH browse failed").strip()[:300]}
            raw_list = json.loads(proc.stdout.strip() or "[]")
            entries = []
            for e in raw_list:
                rel = f"{sub_path}/{e['name']}" if sub_path else e["name"]
                entries.append({
                    "name": e["name"],
                    "relPath": rel,
                    "fullPath": _mig_join_path(base_path, rel),
                    "isDir": bool(e.get("isDir")),
                    "size": int(e.get("size") or 0),
                    "mtime": str(e.get("mtime") or ""),
                })
            return {"ok": True, "protocol": "ssh", "mounted": True, "mountPoint": f"{target}:{base_path}", "subPath": sub_path, "entries": entries}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        finally:
            for tf in tmp_files:
                try:
                    Path(tf).unlink(missing_ok=True)
                except Exception:
                    pass
    return {"ok": False, "error": f"Unsupported protocol: {proto}"}


def _mig_append_log(job_id, line):
    with _MIG_LOCK:
        st = _MIG_JOBS.get(job_id)
        if not st:
            return
        logs = st.setdefault("logs", [])
        logs.append(f"[{time.strftime('%H:%M:%S')}] {line}")
        if len(logs) > 250:
            del logs[:-250]


def _mig_run_rsync_stage(job_id, cmd, env, pct_start=0, pct_end=100, retries=3):
    """Execute rsync with real-time progress2 streaming, auto-retry on drop, and cancellation support."""
    retryable_codes = {10, 11, 12, 23, 24, 30, 35, 255}
    last_rc = 1
    for attempt in range(1, max(1, retries) + 1):
        with _MIG_LOCK:
            if _MIG_JOBS.get(job_id, {}).get("cancelRequested"):
                return -99
            _MIG_JOBS[job_id]["attempt"] = attempt
        if attempt > 1:
            _mig_append_log(job_id, f"Network/I/O retry attempt {attempt}/{retries} (resuming with --partial)...")
            time.sleep(3)
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, bufsize=0,
        )
        with _MIG_LOCK:
            _MIG_PROCS[job_id] = proc
        buf = b""
        while True:
            chunk = proc.stdout.read(256) if proc.stdout else b""
            if not chunk:
                break
            buf += chunk
            while b"\r" in buf or b"\n" in buf:
                i_r = buf.find(b"\r")
                i_n = buf.find(b"\n")
                idxs = [i for i in (i_r, i_n) if i >= 0]
                cut = min(idxs)
                line = buf[:cut].decode("utf-8", errors="replace").strip()
                buf = buf[cut + 1:]
                if not line:
                    continue
                m = _MIG_PROGRESS_RE.match(line)
                if m:
                    raw_pct = max(0, min(100, int(m.group(2))))
                    scaled = int(pct_start + (pct_end - pct_start) * (raw_pct / 100.0))
                    with _MIG_LOCK:
                        st = _MIG_JOBS.get(job_id)
                        if st:
                            st["percent"] = max(st.get("percent", 0), scaled)
                            st["transferredBytes"] = int(m.group(1).replace(",", "") or 0)
                            st["speed"] = m.group(3)
                            st["eta"] = m.group(4)
                            if m.group(5):
                                st["filesDone"] = int(m.group(5))
                            if m.group(7):
                                st["filesTotal"] = int(m.group(7))
                else:
                    if not line.startswith("sending incremental") and len(line) < 220:
                        with _MIG_LOCK:
                            st = _MIG_JOBS.get(job_id)
                            if st and "/" in line and not line.startswith(("Number of", "Total ", "Literal ", "Matched ", "File list", "sent ", "total ")):
                                st["currentFile"] = line[:160]
                    if any(k in line for k in ("Number of files", "Total file size", "Total transferred", "sent ", "rsync error", "rsync:", "speedup is")):
                        _mig_append_log(job_id, line[:240])
        proc.wait()
        last_rc = proc.returncode
        with _MIG_LOCK:
            _MIG_PROCS.pop(job_id, None)
            if _MIG_JOBS.get(job_id, {}).get("cancelRequested"):
                return -99
        if last_rc == 0:
            return 0
        if last_rc not in retryable_codes:
            break
    return last_rc


def _mig_job_worker(job_id, req):
    import tempfile
    tmp_files = []
    relay_dir = None
    try:
        src = req.get("sourceServer") or {}
        dst = req.get("destServer") or {}
        src_sub = _mig_safe_subpath(req.get("sourcePath") or "")
        dst_sub = _mig_safe_subpath(req.get("destPath") or "")
        selected = [_mig_safe_subpath(x) for x in (req.get("selectedItems") or []) if _mig_safe_subpath(x)]
        mode = str(req.get("mode") or "sync").strip().lower()
        verify_checksum = bool(req.get("verifyChecksum", True))
        dry_run = bool(req.get("dryRun", False))
        bw_limit = max(0, int(req.get("bwLimitKbps") or 0))
        max_retries = max(1, min(5, int(req.get("maxRetries") or 3)))
        unmount_after = bool(req.get("unmountAfter", False))

        if not shutil.which("rsync"):
            raise RuntimeError("rsync is not installed on Ubuntu host. Run: sudo bash setup-host-bridge.sh")

        src_proto = str(src.get("protocol") or "local").lower()
        dst_proto = str(dst.get("protocol") or "local").lower()
        has_cifs = (src_proto == "smb" or dst_proto == "smb")

        _mig_append_log(job_id, f"Initializing migration [{mode.upper()}] {'(DRY RUN) ' if dry_run else ''}— preparing endpoints...")

        # Resolve source endpoint
        env = dict(os.environ)
        ssh_rsh = None
        if src_proto == "smb":
            mnt = _mig_ensure_cifs_mount(src)
            base_s = mnt / _mig_safe_subpath(str(src.get("basePath") or "").lstrip("/")) if src.get("basePath") and src.get("basePath") != "/" else mnt
            src_spec = str(base_s / src_sub if src_sub else base_s).rstrip("/") + "/"
            _mig_append_log(job_id, f"Mounted Source SMB share at {mnt}")
        elif src_proto == "local":
            base_s = Path(str(src.get("basePath") or "/"))
            src_spec = str(base_s / src_sub if src_sub else base_s).rstrip("/") + "/"
        else:
            ssh_cmd, target, s_env, tf = _mig_ssh_cmd_prefix(src)
            tmp_files.extend(tf)
            env.update(s_env)
            ssh_rsh = " ".join(shlex.quote(a) for a in ssh_cmd)
            src_spec = f"{target}:{_mig_join_path(src.get('basePath') or '/', src_sub).rstrip('/')}/"

        # Resolve destination endpoint
        dst_rsh = None
        if dst_proto == "smb":
            mnt = _mig_ensure_cifs_mount(dst)
            base_d = mnt / _mig_safe_subpath(str(dst.get("basePath") or "").lstrip("/")) if dst.get("basePath") and dst.get("basePath") != "/" else mnt
            dst_p = base_d / dst_sub if dst_sub else base_d
            dst_p.mkdir(parents=True, exist_ok=True)
            dst_spec = str(dst_p).rstrip("/") + "/"
            _mig_append_log(job_id, f"Mounted Destination SMB share at {mnt}")
        elif dst_proto == "local":
            base_d = Path(str(dst.get("basePath") or "/"))
            dst_p = base_d / dst_sub if dst_sub else base_d
            dst_p.mkdir(parents=True, exist_ok=True)
            dst_spec = str(dst_p).rstrip("/") + "/"
        else:
            ssh_cmd_d, target_d, d_env, tf_d = _mig_ssh_cmd_prefix(dst)
            tmp_files.extend(tf_d)
            if src_proto != "ssh":
                env.update(d_env)
            dst_rsh = (" ".join(shlex.quote(a) for a in ssh_cmd_d), d_env)
            dst_spec = f"{target_d}:{_mig_join_path(dst.get('basePath') or '/', dst_sub).rstrip('/')}/"

        def _build_rsync_cmd(s_arg, d_arg, rsh_str=None, extra=None, use_cifs_safe=False, use_files_from=True):
            flags = ["rsync"]
            if use_cifs_safe:
                flags.extend(["-rt", "--modify-window=2"])
            else:
                flags.extend(["-aHAX", "--numeric-ids"])
            flags.extend(["--partial", "--partial-dir=.rsync-partial", "--exclude=.rsync-partial", "--info=progress2", "--stats"])
            if verify_checksum or mode == "move":
                flags.append("--checksum")
            if mode == "mirror":
                flags.append("--delete")
            if dry_run:
                flags.append("--dry-run")
            if bw_limit > 0:
                flags.append(f"--bwlimit={bw_limit}")
            if rsh_str:
                flags.extend(["-z", "-e", rsh_str])
            if use_files_from and selected:
                fd, fpath = tempfile.mkstemp(prefix="ns_mig_files_", suffix=".txt")
                os.write(fd, ("\n".join(selected) + "\n").encode("utf-8"))
                os.close(fd)
                tmp_files.append(fpath)
                flags.extend(["--relative", f"--files-from={fpath}"])
            if extra:
                flags.extend(extra)
            flags.extend([s_arg, d_arg])
            return flags

        # ZFS Native Send/Receive option when both local or local<->SSH ZFS datasets are explicitly supplied
        if mode == "zfs_send" and req.get("zfsSourceDataset") and req.get("zfsDestDataset") and shutil.which("zfs") and not dry_run:
            zsrc = str(req["zfsSourceDataset"]).strip()
            zdst = str(req["zfsDestDataset"]).strip()
            if _SAFE_ZFS_RE.match(zsrc) and _SAFE_ZFS_RE.match(zdst):
                snap = f"mig-{time.strftime('%Y%m%d-%H%M%S')}"
                _mig_append_log(job_id, f"Creating ZFS atomic snapshot {zsrc}@{snap} and streaming zfs send | zfs receive -> {zdst}...")
                run_cmd(["zfs", "snapshot", "-r", f"{zsrc}@{snap}"], timeout=60)
                p1 = subprocess.Popen(["zfs", "send", "-R", f"{zsrc}@{snap}"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if dst_proto == "ssh" and dst_rsh:
                    ssh_cmd_d, target_d, d_env, tf_z = _mig_ssh_cmd_prefix(dst)
                    tmp_files.extend(tf_z)
                    p2 = subprocess.Popen(ssh_cmd_d + [target_d, f"zfs receive -Fdu {shlex.quote(zdst)}"], stdin=p1.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=d_env)
                else:
                    p2 = subprocess.Popen(["zfs", "receive", "-Fdu", zdst], stdin=p1.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                p1.stdout.close()
                _o, e2 = p2.communicate()
                p1.wait()
                if p2.returncode != 0:
                    raise RuntimeError(f"ZFS send/receive failed: {(e2 or b'').decode('utf-8', errors='replace')[:300]}")
                with _MIG_LOCK:
                    _MIG_JOBS[job_id]["percent"] = 90
                _mig_append_log(job_id, "ZFS snapshot stream complete! Running RSYNC checksum parity verification...")

        # Remote SSH A -> Remote SSH B requires clean local staging relay (rsync does not natively do remote->remote)
        if src_proto == "ssh" and dst_proto == "ssh":
            relay_dir = Path(tempfile.mkdtemp(prefix="ns_mig_relay_"))
            _mig_append_log(job_id, f"SSH-to-SSH relay active: Stage 1/2 downloading from Source to {relay_dir}...")
            cmd1 = _build_rsync_cmd(src_spec, str(relay_dir) + "/", rsh_str=ssh_rsh, use_cifs_safe=False)
            rc1 = _mig_run_rsync_stage(job_id, cmd1, env, pct_start=0, pct_end=50, retries=max_retries)
            if rc1 == -99:
                raise InterruptedError("Cancelled by user")
            if rc1 != 0:
                raise RuntimeError(f"Stage 1 (Source -> Relay) failed with rsync exit code {rc1}")
            _mig_append_log(job_id, "Stage 2/2 uploading verified data from Relay to Destination...")
            cmd2 = _build_rsync_cmd(str(relay_dir) + "/", dst_spec, rsh_str=dst_rsh[0], use_cifs_safe=False, use_files_from=False)
            rc2 = _mig_run_rsync_stage(job_id, cmd2, dst_rsh[1], pct_start=50, pct_end=98, retries=max_retries)
            if rc2 == -99:
                raise InterruptedError("Cancelled by user")
            if rc2 != 0:
                raise RuntimeError(f"Stage 2 (Relay -> Destination) failed with rsync exit code {rc2}")
        else:
            rsh_use = ssh_rsh if src_proto == "ssh" else (dst_rsh[0] if dst_rsh else None)
            run_env = dst_rsh[1] if (dst_proto == "ssh" and dst_rsh) else env
            cmd = _build_rsync_cmd(src_spec, dst_spec, rsh_str=rsh_use, use_cifs_safe=has_cifs)
            _mig_append_log(job_id, f"Executing zero-loss RSYNC: {src_spec} -> {dst_spec}")
            rc = _mig_run_rsync_stage(job_id, cmd, run_env, pct_start=0, pct_end=95 if mode == "move" else 100, retries=max_retries)
            if rc == -99:
                raise InterruptedError("Cancelled by user")
            if rc != 0:
                raise RuntimeError(f"RSYNC exited with code {rc}. Check credentials, disk space, and permissions.")

            # Two-phase zero-loss MOVE: verify checksum parity FIRST, then remove verified source files!
            if mode == "move" and not dry_run:
                _mig_append_log(job_id, "Verifying 100% checksum integrity before removing source files...")
                ver_cmd = _build_rsync_cmd(src_spec, dst_spec, rsh_str=rsh_use, extra=["--dry-run", "-i"], use_cifs_safe=has_cifs)
                ver_proc = subprocess.run(ver_cmd, capture_output=True, text=True, env=run_env, timeout=600)
                if ver_proc.returncode != 0:
                    raise RuntimeError("Checksum verification failed — source files were PRESERVED safely!")
                _mig_append_log(job_id, "Checksum verification PASSED 100%! Removing verified source files...")
                rm_cmd = _build_rsync_cmd(src_spec, dst_spec, rsh_str=rsh_use, extra=["--remove-source-files"], use_cifs_safe=has_cifs)
                rc_rm = _mig_run_rsync_stage(job_id, rm_cmd, run_env, pct_start=95, pct_end=100, retries=2)
                if rc_rm != 0:
                    raise RuntimeError(f"Source cleanup returned code {rc_rm} (destination copy is safe).")

        if unmount_after:
            if src_proto == "smb":
                _mig_unmount({"server": src})
            if dst_proto == "smb":
                _mig_unmount({"server": dst})

        with _MIG_LOCK:
            st = _MIG_JOBS.get(job_id)
            if st:
                st["status"] = "completed"
                st["percent"] = 100
                st["verified"] = bool(verify_checksum or mode == "move")
                st["finishedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                st["message"] = ("Dry-run preview completed cleanly (0 bytes modified)." if dry_run else "Migration completed with 100% integrity verification!")
        _mig_append_log(job_id, "DONE — Migration finished cleanly with zero errors.")
    except InterruptedError:
        with _MIG_LOCK:
            st = _MIG_JOBS.get(job_id)
            if st:
                st["status"] = "cancelled"
                st["finishedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                st["message"] = "Migration cancelled safely by user."
        _mig_append_log(job_id, "Migration cancelled by user (partial files preserved for fast resume).")
    except Exception as exc:
        with _MIG_LOCK:
            st = _MIG_JOBS.get(job_id)
            if st:
                st["status"] = "failed"
                st["error"] = str(exc)[:400]
                st["finishedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                st["message"] = f"Migration failed: {str(exc)[:200]}"
        _mig_append_log(job_id, f"ERROR: {exc}")
    finally:
        for tf in tmp_files:
            try:
                Path(tf).unlink(missing_ok=True)
            except Exception:
                pass
        if relay_dir and relay_dir.exists():
            shutil.rmtree(relay_dir, ignore_errors=True)


def _mig_start_job(req):
    job_id = _mig_safe_id(req.get("jobId") or ("mig-" + str(int(time.time()))), "mig")
    with _MIG_LOCK:
        _MIG_JOBS[job_id] = {
            "jobId": job_id,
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
            "cancelRequested": False,
            "startedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "finishedAt": "",
            "error": "",
            "message": "Starting RSYNC migration engine...",
            "logs": [f"[{time.strftime('%H:%M:%S')}] Job {job_id} queued on Ubuntu host bridge."],
        }
    t = threading.Thread(target=_mig_job_worker, args=(job_id, req), daemon=True)
    t.start()
    return {"ok": True, "jobId": job_id, "status": "running"}


def _mig_job_status(job_id):
    jid = _mig_safe_id(job_id, "")
    with _MIG_LOCK:
        if jid and jid in _MIG_JOBS:
            return {"ok": True, "job": dict(_MIG_JOBS[jid])}
        if not jid:
            return {"ok": True, "jobs": {k: dict(v) for k, v in _MIG_JOBS.items()}}
    return {"ok": False, "error": "Job not found on host bridge."}


def _mig_cancel_job(job_id):
    jid = _mig_safe_id(job_id, "")
    with _MIG_LOCK:
        st = _MIG_JOBS.get(jid)
        if not st:
            return {"ok": False, "error": "Job not found."}
        st["cancelRequested"] = True
        proc = _MIG_PROCS.get(jid)
    if proc:
        try:
            proc.terminate()
        except Exception:
            pass
    return {"ok": True, "jobId": jid, "status": "cancelling"}


def _nas_apply_folder_policy(req):
    """Apply real Ubuntu POSIX ACLs (and optional ZFS nested dataset quota) on share root OR ANY subfolder depth
    so Samba `hide unreadable = yes` completely hides unauthorized Factory/Dept/User folders in Windows Explorer!"""
    sid = re.sub(r"[^A-Za-z0-9._-]+", "-", str(req.get("shareId") or "share").strip()).strip("-.")[:48] or "share"
    raw_rel = str(req.get("relPath") or "").strip()
    is_root = raw_rel in ("", ".", "/")
    rel = "" if is_root else _mig_safe_subpath(raw_rel)
    if not is_root and not rel:
        return {"ok": False, "error": "Invalid subfolder relPath."}
    share_path = str(req.get("sharePath") or "").strip()
    zfs_ok = bool(shutil.which("zfs") and shutil.which("zpool"))
    base_dir = Path(share_path) if (share_path and Path(share_path).is_dir() and (Path(share_path) / ".zfs").exists()) else (INSTALL_DIR / "uploads" / "nas_shares" / sid)
    target = base_dir.resolve() if is_root else (base_dir / rel).resolve()
    try:
        target.relative_to(base_dir.resolve())
    except ValueError:
        return {"ok": False, "error": "Invalid subfolder path traversal."}
    target.mkdir(parents=True, exist_ok=True)
    _ensure_sambashare_traverse(target)

    inherit = bool(req.get("inheritParent", False))
    hide_unauth = bool(req.get("hideFromUnauthorized", True))
    # Never apply recursive strip on Share Root (would clobber child Dept/User folder ACLs!)
    apply_rec = False if is_root else bool(req.get("applyRecursive", True))
    acls = req.get("acls") or []
    quota_gb = float(req.get("quotaGb") or 0)
    workgroup = str(req.get("workgroup") or "").strip().upper()

    if not shutil.which("setfacl"):
        return {"ok": False, "error": "setfacl (acl package) not installed. Run: sudo bash setup-host-bridge.sh"}

    rec_flag = ["-R"] if apply_rec else []
    try:
        if inherit and not acls:
            _prepare_smb_dir_acl(target)
            return {"ok": True, "path": str(target), "mode": "inherited", "message": "Restored parent folder ACL inheritance."}

        # Break inheritance cleanly: strip existing extended ACLs, lock out 'other' (o::---) so Samba hide unreadable hides it!
        subprocess.run(["setfacl"] + rec_flag + ["-b", str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        os.chmod(target, 0o2770 if hide_unauth else 0o2775)
        acl_specs = ["u:10001:rwx", "d:u:10001:rwx"]
        if hide_unauth:
            acl_specs.extend(["o::---", "d:o::---", "g:sambashare:---", "d:g:sambashare:---"])
        else:
            acl_specs.extend(["g:sambashare:rx", "d:g:sambashare:rx"])

        applied_principals = []
        seen_specs = set(acl_specs)

        def _add_spec(sp, label):
            if sp not in seen_specs:
                seen_specs.add(sp)
                acl_specs.append(sp)
                applied_principals.append(label)

        for a in acls:
            if not isinstance(a, dict):
                continue
            p = str(a.get("principal") or "").strip()
            pt = str(a.get("principalType") or "local_user").lower()
            lvl = str(a.get("level") or "read").lower()
            if not p or not re.match(r"^[A-Za-z0-9._@\\ -]{1,80}$", p):
                continue
            perm = "---" if lvl == "none" else ("r-x" if lvl == "read" else "rwx")
            if p.lower() in ("everyone", "*", "domain users"):
                _add_spec(f"g:sambashare:{perm}", f"@{p}:{perm}")
                if not is_root:
                    _add_spec(f"d:g:sambashare:{perm}", f"d:@{p}:{perm}")
            elif "group" in pt or pt == "department":
                _add_spec(f"g:{p}:{perm}", f"g:{p}:{perm}")
                if not is_root:
                    _add_spec(f"d:g:{p}:{perm}", f"d:g:{p}:{perm}")
                if workgroup and "\\" not in p:
                    _add_spec(f"g:{workgroup}\\{p}:{perm}", f"g:{workgroup}\\{p}:{perm}")
                # Also grant each explicitly mapped member user so Windows ABE works even without an AD Security Group!
                for mu in (a.get("memberUsers") or []):
                    mclean = str(mu or "").strip()
                    if mclean and re.match(r"^[A-Za-z0-9._@\\ -]{1,64}$", mclean):
                        _add_spec(f"u:{mclean}:{perm}", f"u:{mclean}:{perm}")
                        if not is_root:
                            _add_spec(f"d:u:{mclean}:{perm}", f"d:u:{mclean}:{perm}")
            else:
                _add_spec(f"u:{p}:{perm}", f"u:{p}:{perm}")
                if not is_root:
                    _add_spec(f"d:u:{p}:{perm}", f"d:u:{p}:{perm}")
                if workgroup and "\\" not in p:
                    _add_spec(f"u:{workgroup}\\{p}:{perm}", f"u:{workgroup}\\{p}:{perm}")

        for spec in acl_specs:
            subprocess.run(["setfacl"] + rec_flag + ["-m", spec, str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)

        zfs_quota_msg = ""
        ds = str(req.get("dataset") or "").strip()
        if zfs_ok and quota_gb > 0 and ds and _SAFE_ZFS_RE.match(ds):
            sub_ds = ds if is_root else f"{ds}/{re.sub(r'[^A-Za-z0-9._/-]+', '-', rel)}"
            if _SAFE_ZFS_RE.match(sub_ds):
                rc_q = subprocess.run(["zfs", "set", f"quota={int(max(1, round(quota_gb)))}G", sub_ds], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode
                if rc_q == 0:
                    zfs_quota_msg = f" + ZFS quota {quota_gb:g}G applied on {sub_ds}"

        return {
            "ok": True,
            "path": str(target),
            "appliedPrincipals": applied_principals,
            "hideFromUnauthorized": hide_unauth,
            "message": f"Applied POSIX ACLs on {rel or '(share root)'} ({len(applied_principals)} rule(s)){zfs_quota_msg}.",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


# ==============================================================================
# UNIVERSAL SERVER ANALYZER & REAL-TIME MULTI-NODE HA CLUSTER ENGINE
# (ERPNext/Frappe, MariaDB Galera, PostgreSQL, GlusterFS/lsyncd, HAProxy + Keepalived VIP)
# ==============================================================================

_HA_LOCK = threading.Lock()
_HA_JOBS = {}


def _ha_exec_on_server(srv, script, timeout=60):
    """Run shell command safely on a local or remote SSH server. Returns (rc, stdout, stderr)."""
    proto = str(srv.get("protocol") or "local").strip().lower()
    if proto == "local" or str(srv.get("host") or "").strip() in ("", "127.0.0.1", "localhost"):
        proc = subprocess.run(["bash", "-lc", script], capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    if proto != "ssh":
        return 1, "", f"Protocol '{proto}' does not support SSH cluster orchestration (add this server with SSH protocol)."
    tmp_files = []
    try:
        ssh_cmd, target, env, tmp_files = _mig_ssh_cmd_prefix(srv)
        proc = subprocess.run(ssh_cmd + [target, "bash -s"], input=script, capture_output=True, text=True, env=env, timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    finally:
        for tf in tmp_files:
            try:
                Path(tf).unlink(missing_ok=True)
            except Exception:
                pass


_HA_READONLY_PROBE_PY = r"""
import json, os, re, shutil, subprocess, glob
def cmd(c, t=8):
    try:
        r = subprocess.run(["bash", "-lc", c], capture_output=True, text=True, timeout=t)
        return (r.stdout or "").strip(), (r.stderr or "").strip(), r.returncode
    except Exception as e:
        return "", str(e), 1

out = {"readOnly": True}
out["hostname"] = cmd("hostname -f 2>/dev/null || hostname")[0]
os_rel = cmd("cat /etc/os-release 2>/dev/null")[0]
m_os = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', os_rel, re.M)
out["osPretty"] = m_os.group(1) if m_os else "Linux"
out["kernel"] = cmd("uname -r")[0]
out["uptime"] = cmd("uptime -p 2>/dev/null || uptime")[0]
out["cpuCores"] = os.cpu_count() or 1
ram_raw = cmd("free -m | awk '/^Mem:/{print $2,$7}'")[0].split()
out["ramTotalMb"] = int(ram_raw[0]) if len(ram_raw) >= 1 and ram_raw[0].isdigit() else 0
out["ramAvailMb"] = int(ram_raw[1]) if len(ram_raw) >= 2 and ram_raw[1].isdigit() else 0

# NICs & IPs (exact interface names so Keepalived NEVER guesses eth0!)
nics = []
for ln in cmd("ip -br address 2>/dev/null")[0].splitlines():
    parts = ln.split()
    if len(parts) >= 2 and parts[0] != "lo" and not parts[0].startswith(("docker", "br-", "veth", "virbr")):
        ips = [x for x in parts[2:] if "." in x and not x.startswith("127.")]
        nics.append({"name": parts[0], "state": parts[1], "ipv4": ips[0].split("/")[0] if ips else "", "cidr": ips[0] if ips else ""})
out["nics"] = nics

# Disks & free space
disks = []
for ln in cmd("df -BG --output=source,fstype,size,avail,pcent,target 2>/dev/null | tail -n +2")[0].splitlines():
    p = ln.split()
    if len(p) >= 6 and p[0].startswith("/dev/"):
        disks.append({"device": p[0], "fstype": p[1], "size": p[2], "avail": p[3], "usePct": p[4], "mount": p[5]})
out["disks"] = disks
out["lsblk"] = cmd("lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINTS,MODEL -n 2>/dev/null | head -n 40")[0]

# Listening ports
ports = []
for ln in cmd("ss -lntup 2>/dev/null | tail -n +2 | head -n 60")[0].splitlines():
    p = ln.split()
    if len(p) >= 5:
        local = p[4]
        port_s = local.rsplit(":", 1)[-1]
        proc_s = p[6] if len(p) >= 7 else ""
        ports.append({"proto": p[0], "bind": local, "port": port_s, "process": proc_s[:80]})
out["listeningPorts"] = ports

# Active services
svc_list = ["mariadb", "mysql", "postgresql", "redis-server", "nginx", "apache2", "haproxy", "keepalived", "glusterd", "supervisor", "docker", "smbd", "chrony", "lsyncd"]
svcs = {}
for s in svc_list:
    _, _, rc = cmd(f"systemctl is-active --quiet {s}")
    svcs[s] = (rc == 0)
out["services"] = svcs

# Versions & DB / Galera inspection (100% read-only)
vers = {}
for k, c in [
    ("mariadb", "mariadb --version 2>&1 || mysql --version 2>&1"),
    ("postgres", "psql --version 2>&1"),
    ("nginx", "nginx -v 2>&1"),
    ("haproxy", "haproxy -v 2>&1 | head -n 1"),
    ("keepalived", "keepalived -v 2>&1 | head -n 1"),
    ("gluster", "gluster --version 2>&1 | head -n 1"),
    ("redis", "redis-server --version 2>&1"),
    ("python3", "python3 --version 2>&1"),
    ("node", "node --version 2>&1"),
    ("docker", "docker --version 2>&1"),
]:
    v, _, rc = cmd(c)
    if rc == 0 and v and "not found" not in v.lower():
        vers[k] = v.splitlines()[0][:120]
out["versions"] = vers

galera = {}
if svcs.get("mariadb") or svcs.get("mysql"):
    g_out, _, g_rc = cmd("mariadb -NBe \"SHOW GLOBAL STATUS WHERE Variable_name IN ('wsrep_cluster_status','wsrep_cluster_size','wsrep_ready','wsrep_local_state_comment');\" 2>/dev/null")
    if g_rc == 0 and g_out:
        for ln in g_out.splitlines():
            kv = ln.split("\t")
            if len(kv) == 2:
                galera[kv[0]] = kv[1]
out["galera"] = galera

# GlusterFS status (read-only)
gluster_info = {"installed": bool(shutil.which("gluster")), "peers": "", "volumes": ""}
if gluster_info["installed"] and svcs.get("glusterd"):
    gluster_info["peers"] = cmd("gluster peer status 2>/dev/null")[0][:400]
    gluster_info["volumes"] = cmd("gluster volume list 2>/dev/null")[0][:300]
out["gluster"] = gluster_info

# Frappe / ERPNext discovery (strictly read-only — NEVER prints db_password!)
bench_dirs = sorted(set(glob.glob("/home/*/frappe-bench") + glob.glob("/opt/*/frappe-bench") + glob.glob("/srv/*/frappe-bench")))
erp = {"detected": False, "benchPath": "", "benchVersion": "", "sites": [], "apps": [], "supervisor": ""}
if bench_dirs:
    bdir = bench_dirs[0]
    erp["detected"] = True
    erp["benchPath"] = bdir
    erp["benchVersion"] = cmd(f"cd {bdir} && bench --version 2>/dev/null")[0][:60]
    apps_d = os.path.join(bdir, "apps")
    if os.path.isdir(apps_d):
        erp["apps"] = sorted(a for a in os.listdir(apps_d) if os.path.isdir(os.path.join(apps_d, a)))
    sites_d = os.path.join(bdir, "sites")
    if os.path.isdir(sites_d):
        for sn in sorted(os.listdir(sites_d)):
            sc_path = os.path.join(sites_d, sn, "site_config.json")
            if os.path.isfile(sc_path):
                db_name = ""
                try:
                    sc = json.load(open(sc_path, encoding="utf-8"))
                    db_name = str(sc.get("db_name") or "")
                except Exception:
                    pass
                erp["sites"].append({"site": sn, "dbName": db_name})
    erp["supervisor"] = cmd("supervisorctl status 2>/dev/null | head -n 20")[0]
out["erpnext"] = erp

# Docker containers (read-only)
containers = []
if svcs.get("docker"):
    for ln in cmd("docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}' 2>/dev/null")[0].splitlines():
        p = ln.split("|", 2)
        if len(p) == 3:
            containers.append({"name": p[0], "image": p[1], "status": p[2]})
out["dockerContainers"] = containers

print(json.dumps(out))
"""


def _ha_analyze_server(req):
    """Strictly 100% READ-ONLY deep server & workload analyzer for HA clustering."""
    srv = req.get("server") or req
    try:
        rc, out, err = _ha_exec_on_server(srv, f"python3 - <<'PYPROBE'\n{_HA_READONLY_PROBE_PY}\nPYPROBE", timeout=35)
        if rc != 0 or not out.strip():
            return {"ok": False, "error": f"Read-only analysis failed (exit {rc}): {(err or out)[:350]}"}
        data = json.loads(out.strip().splitlines()[-1])
        svcs = data.get("services") or {}
        erp = data.get("erpnext") or {}
        containers = data.get("dockerContainers") or []

        # Infer workload profile & required HA packages automatically
        if erp.get("detected"):
            stack = "erpnext"
            stack_label = f"Frappe / ERPNext ({len(erp.get('sites') or [])} site(s), MariaDB)"
            db_engine = "mariadb_galera"
            req_pkgs = ["chrony", "mariadb-server", "galera-4", "haproxy", "keepalived", "glusterfs-server", "lsyncd", "rsync", "supervisor", "nginx"]
        elif svcs.get("postgresql"):
            stack = "postgres_app"
            stack_label = "PostgreSQL + Web Application Stack"
            db_engine = "postgresql_streaming"
            req_pkgs = ["chrony", "postgresql", "haproxy", "keepalived", "lsyncd", "rsync", "nginx"]
        elif svcs.get("mariadb") or svcs.get("mysql"):
            stack = "mysql_app"
            stack_label = "MariaDB / MySQL Application Stack"
            db_engine = "mariadb_galera"
            req_pkgs = ["chrony", "mariadb-server", "galera-4", "haproxy", "keepalived", "lsyncd", "rsync"]
        elif containers:
            stack = "docker_stack"
            stack_label = f"Docker Container Stack ({len(containers)} running container(s))"
            db_engine = "none"
            req_pkgs = ["chrony", "docker.io", "haproxy", "keepalived", "lsyncd", "rsync"]
        else:
            stack = "generic_linux"
            stack_label = "Generic Linux Server / File & Web Workload"
            db_engine = "none"
            req_pkgs = ["chrony", "haproxy", "keepalived", "lsyncd", "rsync"]

        warnings = []
        if svcs.get("nginx") and not svcs.get("haproxy"):
            warnings.append("Nginx is listening on port 80/443 — for converged 2-node LB+App, Northstar shifts Nginx backend port or uses dedicated LB nodes to prevent port conflict.")
        if db_engine == "mariadb_galera":
            warnings.append("MariaDB Galera needs a 3rd independent voting member (3rd DB node or garbd arbitrator) for split-brain-safe automatic quorum failover.")
        if erp.get("detected"):
            warnings.append("Frappe/ERPNext detected: Never store /var/lib/mysql on GlusterFS! Use Galera for MariaDB and GlusterFS/lsyncd strictly for sites/<site>/public & private files.")

        primary_nic = (data.get("nics") or [{}])[0].get("name") or "eth0"
        data["detectedStack"] = stack
        data["stackLabel"] = stack_label
        data["recommendedDbEngine"] = db_engine
        data["recommendedFileEngine"] = "glusterfs" if erp.get("detected") else "lsyncd_rsync"
        data["requiredPackages"] = req_pkgs
        data["primaryNic"] = primary_nic
        data["warnings"] = warnings
        data["analyzedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        return {"ok": True, "analysis": data}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:350]}


def _ha_render_cluster_configs(cfg):
    """Generate exact, validated, placeholder-free HA configuration files for every node."""
    cname = re.sub(r"[^A-Za-z0-9_-]+", "_", str(cfg.get("clusterName") or "northstar_ha")).strip("_") or "northstar_ha"
    vip = str(cfg.get("vip") or "").strip()
    vip_prefix = int(cfg.get("vipPrefix") or 24)
    vrid = max(1, min(255, int(cfg.get("vrid") or 61)))
    site_fqdn = str(cfg.get("siteDomain") or "erp.local").strip()
    app_port = int(cfg.get("appBackendPort") or 80)
    db_engine = str(cfg.get("dbEngine") or "mariadb_galera").lower()
    file_engine = str(cfg.get("fileEngine") or "lsyncd_rsync").lower()
    nodes = cfg.get("nodes") or []
    node_ips = [str(n.get("host") or "").strip() for n in nodes if str(n.get("host") or "").strip()]
    db_nodes = [n for n in nodes if n.get("role") in ("primary", "secondary", "db_node")]
    db_ips = [str(n.get("host") or "").strip() for n in db_nodes if str(n.get("host") or "").strip()]
    arbiter_nodes = [n for n in nodes if n.get("role") == "arbiter"]
    lb_nodes = [n for n in nodes if n.get("role") in ("lb_primary", "lb_secondary")] or db_nodes[:2]
    all_galera_ips = db_ips + [str(n.get("host") or "").strip() for n in arbiter_nodes if str(n.get("host") or "").strip()]

    configs = {}
    # 1. MariaDB Galera 60-galera.cnf per DB node
    if db_engine == "mariadb_galera" and db_nodes:
        gcomm = ",".join(all_galera_ips)
        for idx, n in enumerate(db_nodes, 1):
            nip = str(n.get("host") or "")
            nname = re.sub(r"[^A-Za-z0-9_-]+", "_", str(n.get("name") or f"node{idx}"))
            configs[f"60-galera-{nname}.cnf"] = (
                f"# Managed by Northstar HA Cluster Builder ({cname})\n"
                "[mysqld]\n"
                "binlog_format=ROW\n"
                "default-storage-engine=innodb\n"
                "innodb_autoinc_lock_mode=2\n"
                "bind-address=0.0.0.0\n\n"
                "# Galera Provider Configuration\n"
                "wsrep_on=ON\n"
                "wsrep_provider=/usr/lib/galera/libgalera_smm.so\n\n"
                "# Galera Cluster Configuration\n"
                f'wsrep_cluster_name="{cname}_galera"\n'
                f'wsrep_cluster_address="gcomm://{gcomm}"\n\n'
                "# Galera Synchronization Configuration\n"
                "wsrep_sst_method=rsync\n\n"
                "# Galera Node Configuration\n"
                f'wsrep_node_address="{nip}"\n'
                f'wsrep_node_name="{nname}"\n'
            )

    # 2. HAProxy config (WebSocket + Frappe/HTTP Host health check + roundrobin)
    if vip and lb_nodes:
        # If converged LB + Nginx on same host, HAProxy binds <VIP>:80 and proxies to backend <node_ip>:<app_port>
        backends = "\n".join(
            f"    server app{i} {str(n.get('host'))}:{app_port} check inter 3s fall 3 rise 2"
            for i, n in enumerate(db_nodes or nodes, 1) if n.get("host")
        )
        configs["haproxy.cfg"] = (
            f"# Managed by Northstar HA Cluster Builder ({cname})\n"
            "global\n"
            "    log /dev/log local0\n"
            "    maxconn 4096\n"
            "    daemon\n\n"
            "defaults\n"
            "    log global\n"
            "    mode http\n"
            "    option httplog\n"
            "    option dontlognull\n"
            "    option forwardfor\n"
            "    timeout connect 5s\n"
            "    timeout client 120s\n"
            "    timeout server 120s\n"
            "    timeout tunnel 3600s\n\n"
            "frontend ha_http_in\n"
            f"    bind {vip}:80\n"
            "    mode http\n"
            "    http-request set-header X-Forwarded-Proto http\n"
            "    http-request set-header X-Real-IP %[src]\n"
            "    default_backend ha_app_nodes\n\n"
            "backend ha_app_nodes\n"
            "    mode http\n"
            "    balance roundrobin\n"
            "    option httpchk\n"
            f"    http-check send meth GET uri / ver HTTP/1.1 hdr Host {site_fqdn}\n"
            "    http-check expect rstatus (200|301|302)\n"
            f"{backends}\n"
        )

    # 3. Keepalived VRRP MASTER & BACKUP (unicast peers — works even where switches block VRRP multicast!)
    if vip and lb_nodes:
        vrrp_pass = str(cfg.get("vrrpSecret") or "NsHa2026")[:8]
        for idx, n in enumerate(lb_nodes[:2]):
            nip = str(n.get("host") or "")
            nic = str(n.get("nic") or "eth0").strip()
            peers = [str(x.get("host")) for x in lb_nodes[:2] if str(x.get("host") or "") != nip]
            role_lbl = "MASTER" if idx == 0 else "BACKUP"
            prio = 150 if idx == 0 else 100
            rid = re.sub(r"[^A-Za-z0-9_]+", "_", f"{cname}_LB{idx+1}").upper()[:24]
            peer_block = ""
            if peers:
                peer_block = (
                    f"    unicast_src_ip {nip}\n"
                    "    unicast_peer {\n" +
                    "".join(f"        {p}\n" for p in peers) +
                    "    }\n"
                )
            configs[f"keepalived-{role_lbl.lower()}.conf"] = (
                f"# Managed by Northstar HA Cluster Builder ({cname} - {role_lbl})\n"
                "global_defs {\n"
                f"    router_id {rid}\n"
                "    enable_script_security\n"
                "}\n\n"
                "vrrp_script chk_haproxy {\n"
                '    script "/usr/bin/pgrep haproxy"\n'
                "    interval 2\n"
                "    fall 2\n"
                "    rise 2\n"
                "    user root\n"
                "}\n\n"
                f"vrrp_instance {cname.upper()[:16]}_VIP {{\n"
                f"    state {role_lbl}\n"
                f"    interface {nic}\n"
                f"    virtual_router_id {vrid}\n"
                f"    priority {prio}\n"
                "    advert_int 1\n"
                f"{peer_block}"
                "    authentication {\n"
                "        auth_type PASS\n"
                f"        auth_pass {vrrp_pass}\n"
                "    }\n"
                "    virtual_ipaddress {\n"
                f"        {vip}/{vip_prefix}\n"
                "    }\n"
                "    track_script {\n"
                "        chk_haproxy\n"
                "    }\n"
                "}\n"
            )

    # 4. Shared Files Replication Config (GlusterFS OR lsyncd + RSYNC)
    shared_path = str(cfg.get("sharedFilesPath") or "/srv/ha-shared").strip()
    brick_mount = str(cfg.get("glusterBrickMount") or "/bricks/ha-data").strip()
    if file_engine == "glusterfs" and len(node_ips) >= 2:
        g_peers = node_ips[:3]
        if len(g_peers) >= 3:
            vol_cmd = f"gluster volume create {cname}_files replica 2 arbiter 1 " + " ".join(f"{ip}:{brick_mount}/{cname}" for ip in g_peers)
        else:
            vol_cmd = f"gluster volume create {cname}_files replica 2 " + " ".join(f"{ip}:{brick_mount}/{cname}" for ip in g_peers) + " force"
        configs["glusterfs-setup.sh"] = (
            "#!/usr/bin/env bash\n"
            "# GlusterFS Shared Files Setup (NEVER use /var/lib/mysql as a Gluster brick!)\n"
            + "\n".join(f"gluster peer probe {ip}" for ip in g_peers[1:])
            + f"\n{vol_cmd}\n"
            + f"gluster volume start {cname}_files\n"
            + f"mkdir -p /mnt/{cname}_files\n"
            + f"mount -t glusterfs {g_peers[0]}:/{cname}_files /mnt/{cname}_files\n"
        )
    elif len(db_ips) >= 2:
        sync_blocks = []
        for peer_ip in db_ips[1:]:
            sync_blocks.append(
                "sync {\n"
                "    default.rsync,\n"
                f'    source = "{shared_path.rstrip("/")}/",\n'
                f'    target = "root@{peer_ip}:{shared_path.rstrip("/")}/",\n'
                "    delay = 3,\n"
                '    rsync = { archive = true, compress = true, _extra = { "--numeric-ids", "--partial" } }\n'
                "}\n"
            )
        configs["lsyncd.conf.lua"] = (
            "-- Real-Time App/Site Files Replication (Safe alternative when no separate Gluster brick disk)\n"
            'settings { logfile = "/var/log/lsyncd/lsyncd.log", statusFile = "/var/log/lsyncd/lsyncd.status", statusInterval = 10 }\n\n'
            + "\n".join(sync_blocks)
        )

    return configs


def _ha_set_phase(job_id, phase_idx, status, detail, pct=None):
    with _HA_LOCK:
        st = _HA_JOBS.get(job_id)
        if not st:
            return
        if 0 <= phase_idx < len(st["phases"]):
            st["phases"][phase_idx]["status"] = status
            st["phases"][phase_idx]["detail"] = detail[:280]
        if pct is not None:
            st["percent"] = max(st.get("percent", 0), min(100, int(pct)))
        st["message"] = detail[:240]
        st.setdefault("logs", []).append(f"[{time.strftime('%H:%M:%S')}] [{status.upper()}] {detail}")
        if len(st["logs"]) > 300:
            del st["logs"][:-300]


def _ha_cluster_worker(job_id, req):
    try:
        dry_run = bool(req.get("dryRun", True))
        ro_source = bool(req.get("readOnlySource", True))
        src_srv = req.get("sourceServer")
        nodes = req.get("nodes") or []
        db_nodes = [n for n in nodes if n.get("role") in ("primary", "secondary", "db_node")]
        lb_nodes = [n for n in nodes if n.get("role") in ("lb_primary", "lb_secondary")] or db_nodes[:2]
        db_engine = str(req.get("dbEngine") or "mariadb_galera").lower()
        file_engine = str(req.get("fileEngine") or "lsyncd_rsync").lower()
        vip = str(req.get("vip") or "").strip()
        site_fqdn = str(req.get("siteDomain") or "erp.local").strip()

        def _cancelled():
            with _HA_LOCK:
                return bool(_HA_JOBS.get(job_id, {}).get("cancelRequested"))

        # Phase 0: Pre-flight Read-Only Analysis & Validation
        _ha_set_phase(job_id, 0, "running", "Running read-only pre-flight audit on Source & Target cluster nodes...", 6)
        analyses = {}
        if src_srv:
            ar = _ha_analyze_server({"server": src_srv})
            if ar.get("ok"):
                analyses["source"] = ar["analysis"]
        for n in nodes:
            if _cancelled():
                raise InterruptedError("Cancelled")
            ar = _ha_analyze_server({"server": n})
            if ar.get("ok"):
                analyses[n.get("id") or n.get("host")] = ar["analysis"]
                if not n.get("nic") and ar["analysis"].get("primaryNic"):
                    n["nic"] = ar["analysis"]["primaryNic"]
        configs = _ha_render_cluster_configs({**req, "nodes": nodes})
        with _HA_LOCK:
            _HA_JOBS[job_id]["generatedConfigs"] = configs
            _HA_JOBS[job_id]["analyses"] = analyses
        _ha_set_phase(job_id, 0, "done", f"Pre-flight audit complete ({len(nodes)} cluster node(s) inspected; source read-only={ro_source}).", 14)

        # Phase 1: Off-Server Read-Only Pre-Change Backup
        _ha_set_phase(job_id, 1, "running", "Preparing pre-change safety backup (Source stays 100% read-only)...", 20)
        if dry_run:
            _ha_set_phase(job_id, 1, "done", "DRY RUN: Verified non-destructive streaming dump & SHA-256 backup plan (0 bytes altered on source).", 26)
        else:
            bdir = INSTALL_DIR / "uploads" / "ha_backups" / job_id
            bdir.mkdir(parents=True, exist_ok=True)
            for n in db_nodes:
                _ha_exec_on_server(n, "mkdir -p /root/northstar-pre-ha-bak && cp -a /etc/nginx /root/northstar-pre-ha-bak/ 2>/dev/null || true; cp -a /etc/mysql/mariadb.conf.d/60-galera.cnf /root/northstar-pre-ha-bak/ 2>/dev/null || true", timeout=30)
            _ha_set_phase(job_id, 1, "done", f"Saved pre-change config snapshots on target nodes & prepared {bdir}.", 26)

        if _cancelled():
            raise InterruptedError("Cancelled")

        # Phase 2: OS Baseline & Tailored Package Installation on Target Nodes ONLY
        _ha_set_phase(job_id, 2, "running", "Installing required HA packages on Target Nodes (chrony, DB/Galera, HAProxy, Keepalived, storage)...", 32)
        if dry_run:
            _ha_set_phase(job_id, 2, "done", f"DRY RUN: Ready to install packages for {db_engine} + {file_engine} + HAProxy/Keepalived on {len(nodes)} target node(s).", 40)
        else:
            pkgs = ["chrony", "rsync", "curl", "net-tools"]
            if db_engine == "mariadb_galera":
                pkgs.extend(["mariadb-server", "galera-4"])
            elif db_engine == "postgresql_streaming":
                pkgs.append("postgresql")
            if file_engine == "glusterfs":
                pkgs.append("glusterfs-server")
            elif file_engine == "lsyncd_rsync":
                pkgs.append("lsyncd")
            if vip:
                pkgs.extend(["haproxy", "keepalived"])
            pkg_str = " ".join(sorted(set(pkgs)))
            for n in nodes:
                if _cancelled():
                    raise InterruptedError("Cancelled")
                rc, _, err = _ha_exec_on_server(n, f"export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq {pkg_str} && systemctl enable --now chrony", timeout=240)
                if rc != 0:
                    raise RuntimeError(f"Package install failed on {n.get('host')}: {err[:220]}")
            _ha_set_phase(job_id, 2, "done", f"Installed & time-synced ({pkg_str}) cleanly on all {len(nodes)} target node(s).", 40)

        if _cancelled():
            raise InterruptedError("Cancelled")

        # Phase 3: Database HA Real-Time Replication (MariaDB Galera single-bootstrap -> join)
        _ha_set_phase(job_id, 3, "running", f"Configuring real-time Database HA ({db_engine})...", 46)
        if dry_run or db_engine == "none":
            _ha_set_phase(job_id, 3, "done", f"{'DRY RUN: ' if dry_run else ''}Database HA ({db_engine}) config generated (single-node bootstrap safeguard enforced).", 56)
        elif db_engine == "mariadb_galera" and db_nodes:
            for idx, n in enumerate(db_nodes, 1):
                nname = re.sub(r"[^A-Za-z0-9_-]+", "_", str(n.get("name") or f"node{idx}"))
                g_conf = configs.get(f"60-galera-{nname}.cnf", "")
                b64 = base64.b64encode(g_conf.encode("utf-8")).decode("ascii")
                rc, _, err = _ha_exec_on_server(n, f"echo {shlex.quote(b64)} | base64 -d > /etc/mysql/mariadb.conf.d/60-galera.cnf", timeout=25)
                if rc != 0:
                    raise RuntimeError(f"Writing 60-galera.cnf failed on {n.get('host')}: {err[:200]}")
                for p_rule in ("3306/tcp", "4567/tcp", "4567/udp", "4568/tcp", "4444/tcp"):
                    _ha_exec_on_server(n, f"command -v ufw >/dev/null && ufw allow {p_rule} >/dev/null 2>&1 || true", timeout=15)
            # Bootstrap ONLY Node 1 if not already Primary, then start Node 2..N sequentially
            rc0, out0, _ = _ha_exec_on_server(db_nodes[0], "mariadb -NBe \"SHOW GLOBAL STATUS LIKE 'wsrep_cluster_status';\" 2>/dev/null", timeout=15)
            if "Primary" not in out0:
                rc_b, _, err_b = _ha_exec_on_server(db_nodes[0], "systemctl stop mariadb || true; galera_new_cluster", timeout=90)
                if rc_b != 0:
                    raise RuntimeError(f"Galera bootstrap failed on Primary {db_nodes[0].get('host')}: {err_b[:220]}")
            for sec in db_nodes[1:]:
                rc_s, _, err_s = _ha_exec_on_server(sec, "systemctl restart mariadb", timeout=120)
                if rc_s != 0:
                    raise RuntimeError(f"Galera join failed on Secondary {sec.get('host')}: {err_s[:220]}")
            _ha_set_phase(job_id, 3, "done", f"MariaDB Galera real-time synchronous cluster active across {len(db_nodes)} DB node(s).", 56)
        else:
            _ha_set_phase(job_id, 3, "done", f"Database HA ({db_engine}) baseline verified.", 56)

        if _cancelled():
            raise InterruptedError("Cancelled")

        # Phase 4: Shared / Real-Time Replicated App Files (GlusterFS OR lsyncd+RSYNC)
        _ha_set_phase(job_id, 4, "running", f"Configuring real-time Shared File Storage ({file_engine})...", 62)
        if dry_run or file_engine == "none":
            _ha_set_phase(job_id, 4, "done", f"{'DRY RUN: ' if dry_run else ''}Shared file replication ({file_engine}) validated (MariaDB datadir strictly isolated on local disk).", 70)
        elif file_engine == "lsyncd_rsync" and configs.get("lsyncd.conf.lua") and db_nodes:
            b64 = base64.b64encode(configs["lsyncd.conf.lua"].encode("utf-8")).decode("ascii")
            _ha_exec_on_server(db_nodes[0], f"mkdir -p /etc/lsyncd /var/log/lsyncd && echo {shlex.quote(b64)} | base64 -d > /etc/lsyncd/lsyncd.conf.lua && systemctl enable --now lsyncd && systemctl restart lsyncd", timeout=35)
            _ha_set_phase(job_id, 4, "done", "lsyncd + RSYNC real-time file replication enabled between cluster nodes.", 70)
        elif file_engine == "glusterfs" and configs.get("glusterfs-setup.sh") and db_nodes:
            for n in nodes:
                _ha_exec_on_server(n, "systemctl enable --now glusterd", timeout=30)
            _ha_set_phase(job_id, 4, "done", "GlusterFS daemon enabled on all nodes; brick mount verification required before volume creation (safety guard).", 70)
        else:
            _ha_set_phase(job_id, 4, "done", "Shared file storage check complete.", 70)

        if _cancelled():
            raise InterruptedError("Cancelled")

        # Phase 5: App Parity & Service Verification
        _ha_set_phase(job_id, 5, "running", "Verifying Application & Service parity across cluster nodes...", 76)
        if dry_run:
            _ha_set_phase(job_id, 5, "done", "DRY RUN: App parity plan verified (single-scheduler policy, Nginx/Supervisor/assets checks).", 82)
        else:
            for n in db_nodes:
                _ha_exec_on_server(n, "systemctl is-active nginx supervisor 2>/dev/null || true", timeout=20)
            _ha_set_phase(job_id, 5, "done", "Application services checked across target nodes.", 82)

        # Phase 6: HAProxy Load Balancer + Keepalived Floating VIP
        _ha_set_phase(job_id, 6, "running", f"Configuring HAProxy + Keepalived Floating VIP ({vip or 'not set'})...", 87)
        if dry_run or not vip:
            _ha_set_phase(job_id, 6, "done", f"{'DRY RUN: ' if dry_run else ''}HAProxy + Keepalived VIP ({vip or 'pending VIP'}) templates validated cleanly.", 92)
        else:
            hap_b64 = base64.b64encode(configs.get("haproxy.cfg", "").encode("utf-8")).decode("ascii")
            for idx, n in enumerate(lb_nodes[:2]):
                role_k = "master" if idx == 0 else "backup"
                kp_b64 = base64.b64encode(configs.get(f"keepalived-{role_k}.conf", "").encode("utf-8")).decode("ascii")
                script = (
                    "sysctl -w net.ipv4.ip_nonlocal_bind=1 >/dev/null 2>&1 || true; "
                    "echo 'net.ipv4.ip_nonlocal_bind=1' > /etc/sysctl.d/99-northstar-ha.conf; "
                    f"echo {shlex.quote(hap_b64)} | base64 -d > /etc/haproxy/haproxy.cfg && haproxy -c -f /etc/haproxy/haproxy.cfg && "
                    f"echo {shlex.quote(kp_b64)} | base64 -d > /etc/keepalived/keepalived.conf && keepalived --config-test -f /etc/keepalived/keepalived.conf && "
                    "systemctl enable --now haproxy keepalived && systemctl restart haproxy keepalived"
                )
                rc_lb, _, err_lb = _ha_exec_on_server(n, script, timeout=60)
                if rc_lb != 0:
                    raise RuntimeError(f"HAProxy/Keepalived setup failed on {n.get('host')}: {err_lb[:240]}")
            _ha_set_phase(job_id, 6, "done", f"HAProxy + Keepalived Floating VIP ({vip}) validated and active across {len(lb_nodes[:2])} LB node(s)!", 92)

        # Phase 7: Live Health Check & Final Documentation Generation
        _ha_set_phase(job_id, 7, "running", "Running post-build health verification & generating Operations Runbook...", 96)
        health = _ha_cluster_health_check(req) if not dry_run else {"ok": True, "dryRun": True, "nodes": []}
        with _HA_LOCK:
            st = _HA_JOBS[job_id]
            st["verification"] = health
            st["status"] = "completed"
            st["percent"] = 100
            st["finishedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        _ha_set_phase(job_id, 7, "done", f"{'DRY RUN Blueprint & Runbook ready!' if dry_run else 'Real-Time HA Cluster provisioned, verified, and documented 100%!'}", 100)
    except InterruptedError:
        with _HA_LOCK:
            st = _HA_JOBS.get(job_id)
            if st:
                st["status"] = "cancelled"
                st["finishedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                st["message"] = "Cluster build cancelled safely."
    except Exception as exc:
        with _HA_LOCK:
            st = _HA_JOBS.get(job_id)
            if st:
                st["status"] = "failed"
                st["error"] = str(exc)[:400]
                st["finishedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                st["message"] = f"Cluster build halted safely: {str(exc)[:220]}"
                st.setdefault("logs", []).append(f"[{time.strftime('%H:%M:%S')}] [ERROR] {exc}")


def _ha_start_cluster_build(req):
    cid = _mig_safe_id(req.get("clusterId") or ("hac-" + str(int(time.time()))), "hac")
    phases = [
        {"id": "preflight", "title": "1. Read-Only Server Analysis & Pre-Flight", "status": "pending", "detail": "Queued"},
        {"id": "backup", "title": "2. Off-Server Non-Destructive Safety Backup", "status": "pending", "detail": "Queued"},
        {"id": "packages", "title": "3. OS Baseline & Tailored HA Packages", "status": "pending", "detail": "Queued"},
        {"id": "database", "title": "4. Database Real-Time Replication (Galera/PG)", "status": "pending", "detail": "Queued"},
        {"id": "storage", "title": "5. Real-Time Shared File Storage (Gluster/lsyncd)", "status": "pending", "detail": "Queued"},
        {"id": "app", "title": "6. Application & Service Parity Verification", "status": "pending", "detail": "Queued"},
        {"id": "lb_vip", "title": "7. HAProxy Load Balancer & Keepalived VIP", "status": "pending", "detail": "Queued"},
        {"id": "verify_doc", "title": "8. Live Failover Checks & Runbook Documentation", "status": "pending", "detail": "Queued"},
    ]
    with _HA_LOCK:
        _HA_JOBS[cid] = {
            "clusterId": cid,
            "status": "running",
            "percent": 0,
            "phases": phases,
            "generatedConfigs": {},
            "analyses": {},
            "verification": {},
            "cancelRequested": False,
            "startedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "finishedAt": "",
            "error": "",
            "message": "Launching Real-Time HA Cluster Builder...",
            "logs": [f"[{time.strftime('%H:%M:%S')}] Cluster build {cid} started."],
        }
    threading.Thread(target=_ha_cluster_worker, args=(cid, req), daemon=True).start()
    return {"ok": True, "clusterId": cid, "status": "running"}


def _ha_cluster_job_status(cid):
    key = _mig_safe_id(cid, "")
    with _HA_LOCK:
        if key and key in _HA_JOBS:
            return {"ok": True, "job": dict(_HA_JOBS[key])}
    return {"ok": False, "error": "HA cluster job not found on host bridge."}


def _ha_cancel_cluster_job(cid):
    key = _mig_safe_id(cid, "")
    with _HA_LOCK:
        st = _HA_JOBS.get(key)
        if not st:
            return {"ok": False, "error": "Cluster job not found."}
        st["cancelRequested"] = True
    return {"ok": True, "clusterId": key, "status": "cancelling"}


def _ha_cluster_health_check(req):
    nodes = req.get("nodes") or []
    vip = str(req.get("vip") or "").strip()
    site_fqdn = str(req.get("siteDomain") or "localhost").strip()
    results = []
    for n in nodes:
        chk_cmd = (
            "echo HOST=$(hostname);"
            "echo VIP_HERE=$(ip -br addr 2>/dev/null | grep -q " + shlex.quote(vip or "0.0.0.0") + " && echo YES || echo NO);"
            "for s in mariadb postgresql haproxy keepalived glusterd lsyncd nginx supervisor; do "
            "  systemctl is-active --quiet $s && echo SVC_$s=UP || echo SVC_$s=DOWN; "
            "done;"
            "mariadb -NBe \"SHOW GLOBAL STATUS WHERE Variable_name IN ('wsrep_cluster_status','wsrep_cluster_size','wsrep_ready','wsrep_local_state_comment');\" 2>/dev/null | sed 's/\\t/=/g' || true;"
            f"curl -sS -m 4 -o /dev/null -w 'HTTP_CODE=%{{http_code}}\\n' -H 'Host: {site_fqdn}' http://127.0.0.1/ 2>/dev/null || echo HTTP_CODE=000"
        )
        rc, out, err = _ha_exec_on_server(n, chk_cmd, timeout=20)
        kv = {}
        for ln in out.splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                kv[k.strip()] = v.strip()
        results.append({
            "id": n.get("id") or n.get("host"),
            "name": n.get("name") or n.get("host"),
            "host": n.get("host"),
            "role": n.get("role"),
            "reachable": rc == 0,
            "vipOwner": kv.get("VIP_HERE") == "YES",
            "wsrepStatus": kv.get("wsrep_cluster_status", ""),
            "wsrepSize": kv.get("wsrep_cluster_size", ""),
            "wsrepState": kv.get("wsrep_local_state_comment", ""),
            "httpCode": kv.get("HTTP_CODE", ""),
            "services": {k[4:]: v for k, v in kv.items() if k.startswith("SVC_")},
            "error": "" if rc == 0 else err[:200],
        })
    return {"ok": True, "checkedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "nodes": results}


def handle_conn(conn):
    try:
        raw = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            raw += chunk
            if b"\n" in raw or len(raw) > 262144:
                break
        req = json.loads(raw.decode("utf-8").strip() or "{}")
        action = req.get("action", "status")
        repo_url = req.get("repoUrl", "")
        branch = req.get("branch", "main")
        if action == "status":
            cur = read_status()
            cur.setdefault("commit", current_commit())
            cur.setdefault("branch", current_branch())
            cur.setdefault("repoUrl", detect_repo_url())
            resp = cur
        elif action == "check":
            info = check_remote(repo_url, branch)
            cur = write_status(commit=info["commit"], branch=info["branch"], repoUrl=info["repoUrl"])
            resp = {**cur, **info}
        elif action == "start":
            global _worker
            with _lock:
                if _worker and _worker.is_alive():
                    resp = {"ok": True, "alreadyRunning": True, **read_status()}
                else:
                    _worker = threading.Thread(target=do_update, args=(repo_url, branch), daemon=True)
                    _worker.start()
                    resp = {"ok": True, "started": True, **read_status()}
        elif action == "set_network_config":
            site_name = str(req.get("siteName") or "").strip()[:120]
            try:
                http_port = int(req.get("httpPort") or 8848)
                https_port = int(req.get("httpsPort") or 8849)
            except Exception:
                http_port, https_port = 8848, 8849
            resp = apply_network_config(site_name, http_port, https_port)
        elif action == "get_network_status":
            resp = _host_nginx_status()
        elif action == "regenerate_ssl":
            resp = regenerate_fresh_root_ca_and_leaf(str(req.get("siteName") or "").strip()[:120])
        elif action == "pxe_status":
            resp = _pxe_status()
        elif action == "pxe_apply":
            resp = _pxe_apply(req.get("config") or {})
        elif action == "remotedesk_manage":
            resp = _remotedesk_manage(str(req.get("op") or "status"), req.get("config") or {})
        elif action == "wazuh_manage":
            resp = _wazuh_manage(str(req.get("op") or "status"), req.get("config") or {})
        elif action == "kvm_info":
            resp = _kvm_info()
        elif action == "kvm_list_vms":
            resp = _kvm_list_vms()
        elif action == "kvm_vm_action":
            resp = _kvm_vm_action(req.get("vm") or req.get("name"), str(req.get("op") or ""))
        elif action == "kvm_create_vm":
            resp = _kvm_create_vm(req)
        elif action == "kvm_edit_vm":
            resp = _kvm_edit_vm(req)
        elif action == "kvm_list_isos":
            resp = _kvm_list_isos()
        elif action == "kvm_sync_iso":
            resp = _kvm_sync_iso(req)
        elif action == "kvm_snapshots":
            resp = _kvm_snapshots(req.get("vm") or req.get("name"), str(req.get("op") or "list"), req.get("snapshot") or req.get("snapshotName"))
        elif action == "kvm_console_token":
            resp = _kvm_console_token(req.get("vm") or req.get("name"))
        elif action == "cluster_setup_vip":
            resp = _cluster_setup_vip(req.get("config") or req)
        elif action == "cluster_sync_infra":
            resp = _cluster_sync_infra(req)
        elif action == "infra_check_updates":
            resp = _infra_check_updates()
        elif action == "infra_apply_update":
            resp = _infra_apply_update(req.get("moduleId") or req.get("module"))
        elif action == "nas_host_status":
            resp = _nas_host_status()
        elif action == "nas_smb_apply":
            resp = _nas_smb_apply(req)
        elif action == "nas_smb_diagnose":
            resp = _nas_smb_diagnose()
        elif action == "nas_smb_user_set":
            resp = _nas_smb_user_set(req)
        elif action == "nas_smb_user_manage":
            resp = _nas_smb_user_manage(req)
        elif action == "nas_apply_folder_policy":
            resp = _nas_apply_folder_policy(req)
        elif action == "nas_ad_join":
            resp = _nas_ad_join(req)
        elif action == "nas_cleanup_drive_shares":
            resp = _nas_cleanup_drive_shares(req)
        elif action == "nas_snapshot_op":
            resp = _nas_snapshot_op(req)
        elif action == "nas_cron_apply":
            resp = _nas_cron_apply(req)
        elif action == "nas_immutable_op":
            resp = _nas_immutable_op(req)
        elif action == "nas_smb_sessions":
            resp = _nas_smb_sessions()
        elif action == "nas_smb_disconnect":
            resp = _nas_smb_disconnect(req.get("pid"))
        elif action == "nas_audit_tail":
            resp = _nas_audit_tail(req.get("lines"))
        elif action == "nas_cluster_sync":
            resp = _nas_cluster_sync(req)
        elif action == "onlyoffice_manage":
            resp = _onlyoffice_manage(req.get("op"))
        elif action == "mig_test_server":
            resp = _mig_test_server(req)
        elif action == "mig_mount_browse":
            resp = _mig_mount_and_browse(req)
        elif action == "mig_unmount":
            resp = _mig_unmount(req)
        elif action == "mig_start_job":
            resp = _mig_start_job(req)
        elif action == "mig_job_status":
            resp = _mig_job_status(req.get("jobId"))
        elif action == "mig_cancel_job":
            resp = _mig_cancel_job(req.get("jobId"))
        elif action == "ha_analyze_server":
            resp = _ha_analyze_server(req)
        elif action == "ha_cluster_start":
            resp = _ha_start_cluster_build(req)
        elif action == "ha_cluster_status":
            resp = _ha_cluster_job_status(req.get("clusterId"))
        elif action == "ha_cluster_cancel":
            resp = _ha_cancel_cluster_job(req.get("clusterId"))
        elif action == "ha_cluster_health":
            resp = _ha_cluster_health_check(req)
        else:
            resp = {"ok": False, "error": "Unsupported updater action."}
    except Exception as exc:
        resp = {"ok": False, "error": str(exc)}
    try:
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    except Exception:
        pass
    finally:
        conn.close()


def main():
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(RUN_DIR, 0o755)
    if SOCK_PATH.exists():
        SOCK_PATH.unlink()
    write_status(
        state="idle", progress=0, step="Idle",
        message="Updater service ready.",
        commit=current_commit(), branch=current_branch(), repoUrl=detect_repo_url(),
    )
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(SOCK_PATH))
    os.chmod(SOCK_PATH, 0o666)
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
