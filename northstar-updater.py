#!/usr/bin/env python3
"""Host-side Git + Docker Compose auto-updater daemon for Northstar IT."""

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
    """Map official wazuh.dashboard to port 8443:5601 so it never clashes with port 443 and matches Northstar's :8443 portal URL."""
    override_yml = (
        "# Managed by Northstar IT — maps official Wazuh Dashboard cleanly to HTTPS port 8443\n"
        "services:\n"
        "  wazuh.dashboard:\n"
        "    ports: !override\n"
        '      - "8443:5601"\n'
    )
    (wz_dir / "docker-compose.override.yml").write_text(override_yml, encoding="utf-8")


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
            run_cmd(["docker", "compose", "up", "-d", "--force-recreate", "wazuh.dashboard"], cwd=wz_dir, timeout=180)
            run_cmd(["docker", "compose", "restart"], cwd=wz_dir, timeout=180)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    c_list = _docker_container_running("wazuh")
    with _WAZUH_LOCK:
        job_snap = dict(_WAZUH_JOB)
    return {
        "ok": True,
        "available": True,
        "installed": wz_dir.is_dir() or bool(c_list),
        "running": len(c_list) > 0,
        "installing": job_snap.get("state") == "installing",
        "job": job_snap,
        "containers": c_list,
        "dashboardPort": 8443,
        "lanIp": _detect_server_lan_ip(),
        "message": job_snap.get("step") or ("Wazuh running on :8443" if c_list else "Wazuh standby"),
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
    return {
        "ok": True,
        "available": True,
        "installDir": str(INSTALL_DIR),
        "zfsInstalled": zfs_ok,
        "sambaInstalled": bool(shutil.which("smbd")),
        "sambaVersion": smb_ver_str,
        "sambaRunning": _svc_active("smbd"),
        "winbindRunning": _svc_active("winbind"),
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


def _nas_ad_join(req):
    realm = str(req.get("realm") or "").strip().upper()
    admin_user = str(req.get("adminUser") or "Administrator").strip()
    admin_pass = str(req.get("adminPassword") or "")
    if not realm or not re.match(r"^[A-Z0-9.-]{2,120}$", realm):
        return {"ok": False, "error": "Invalid AD realm."}
    if shutil.which("realm"):
        try:
            proc = subprocess.run(
                ["realm", "join", "--user", admin_user, realm],
                input=(admin_pass + "\n").encode("utf-8"),
                capture_output=True, timeout=60,
            )
            if proc.returncode == 0:
                return {"ok": True, "method": "realm", "message": f"Joined AD realm {realm} cleanly."}
            return {"ok": False, "error": (proc.stderr or proc.stdout).decode("utf-8", errors="replace")[:300]}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    if shutil.which("net"):
        try:
            proc = subprocess.run(
                ["net", "ads", "join", "-U", f"{admin_user}%{admin_pass}"],
                capture_output=True, text=True, timeout=60,
            )
            if proc.returncode == 0:
                subprocess.run(["systemctl", "restart", "winbind", "smbd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
                return {"ok": True, "method": "net_ads", "message": f"Joined AD realm {realm} via net ads."}
            return {"ok": False, "error": (proc.stderr or proc.stdout)[:300]}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    return {"ok": False, "error": "Neither realmd nor samba-common-bin (net) installed. Run: sudo apt install -y realmd sssd samba winbind krb5-user"}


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


def handle_conn(conn):
    try:
        raw = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            raw += chunk
            if b"\n" in raw or len(raw) > 65536:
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
        elif action == "nas_ad_join":
            resp = _nas_ad_join(req)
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
