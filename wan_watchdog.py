"""Continuous Multi-Target Real-Time WAN / Internet Health Watchdog for Northstar.

Monitors 5 independent global Tier-1 targets concurrently (Google, Cloudflare, Quad9,
Cisco OpenDNS, Level3/Lumen) every ~1.5s via fast sub-second TCP socket probes
(zero root/ICMP requirement inside Docker, < 0.85s outage detection).

Features:
  - Parallel 5-target probe engine with exact RTT (ms), rolling loss %, and sparkline history
  - Zero single-provider false alarms: WAN DOWN triggers only when ALL 5 independent Tier-1 targets fail simultaneously (0/5)
  - Fraction-of-a-second SSE broadcast (`wan_status`) to every open browser tab
  - Latched Emergency Police Siren state: once triggered, stays active until explicitly silenced by an operator (even if WAN flickers back!)
  - Admin Test Siren button (`POST /api/wan/test-alarm`) + custom 5-target configuration (`PUT /api/wan/config`)
"""

import concurrent.futures
import os
import socket
import threading
import time
import uuid
from datetime import datetime, timezone

from flask import jsonify, request, session


DEFAULT_WAN_TARGETS = [
    {"id": "google", "name": "Google DNS", "host": "8.8.8.8", "port": 53, "provider": "Google Anycast"},
    {"id": "cloudflare", "name": "Cloudflare", "host": "1.1.1.1", "port": 53, "provider": "Cloudflare Edge"},
    {"id": "quad9", "name": "Quad9 DNS", "host": "9.9.9.9", "port": 53, "provider": "Quad9 Global"},
    {"id": "opendns", "name": "Cisco OpenDNS", "host": "208.67.222.222", "port": 53, "provider": "Cisco Umbrella"},
    {"id": "level3", "name": "Level3 / Lumen", "host": "4.2.2.1", "port": 53, "provider": "Lumen Backbone"},
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _probe_tcp_target(host: str, port: int = 53, timeout: float = 0.85) -> tuple[bool, float | None, str]:
    """Sub-second TCP connect probe (works cleanly inside non-root Docker containers without CAP_NET_RAW)."""
    t0 = time.perf_counter()
    try:
        with socket.create_connection((str(host), int(port or 53)), timeout=timeout):
            rtt = round((time.perf_counter() - t0) * 1000.0, 1)
            return True, rtt, ""
    except Exception as exc:
        # Fallback to port 443 on same host if port 53 is firewalled by an upstream ISP/proxy
        if int(port or 53) == 53:
            try:
                t1 = time.perf_counter()
                with socket.create_connection((str(host), 443), timeout=min(0.65, timeout)):
                    rtt = round((time.perf_counter() - t1) * 1000.0, 1)
                    return True, rtt, ""
            except Exception:
                pass
        return False, None, str(exc)[:120]


def register_wan_watchdog_routes(app, deps: dict):
    db_fn = deps["db"]
    signed_in = deps["signed_in"]
    admin_only = deps["admin_only"]
    get_state_doc = deps["get_state_doc"]
    save_state_doc = deps["save_state_doc"]
    broadcast_sse = deps["broadcast_sse"]
    record_notification = deps["record_notification"]

    def _cur_display() -> str:
        prof = session.get("profile") or {}
        return str(prof.get("name") or prof.get("username") or session.get("user") or "Operator")

    def _default_cfg() -> dict:
        return {
            "enabled": True,
            "intervalSec": 1.5,
            "timeoutSec": 0.85,
            "sirenOnDown": True,
            "soundProfile": "police_wail",  # police_wail | emergency_hilo | air_raid
            "targets": [dict(t) for t in DEFAULT_WAN_TARGETS],
        }

    lock = threading.Lock()
    state = {
        "enabled": True,
        "state": "initializing",  # initializing | online | degraded | down
        "onlineCount": 0,
        "totalTargets": len(DEFAULT_WAN_TARGETS),
        "avgLatencyMs": None,
        "uptimePct": 100.0,
        "totalProbes": 0,
        "onlineProbes": 0,
        "consecutiveDown": 0,
        "lastProbeAt": "",
        "downSince": "",
        "lastRecoveredAt": "",
        "sirenActive": False,
        "sirenReason": "",
        "sirenStartedAt": "",
        "sirenRestoredNotice": False,
        "testAlarmActive": False,
        "silencedBy": "",
        "silencedAt": "",
        "targets": [
            {
                **t,
                "online": None,
                "latencyMs": None,
                "lossPct": 0.0,
                "probes": 0,
                "okProbes": 0,
                "lastOkAt": "",
                "lastError": "",
                "history": [],  # last 24 RTT values (None = timeout)
            }
            for t in DEFAULT_WAN_TARGETS
        ],
        "outageHistory": [],
        "config": _default_cfg(),
    }

    probe_fn_box = {"fn": _probe_tcp_target}
    started_flag = {"running": False}
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=6, thread_name_prefix="ns-wan-probe")

    def _load_cfg_from_db():
        try:
            with db_fn() as conn:
                saved = get_state_doc(conn, "wan_watchdog_cfg", {})
                if isinstance(saved, dict) and saved:
                    with lock:
                        cfg = dict(state["config"])
                        if "enabled" in saved:
                            cfg["enabled"] = bool(saved["enabled"])
                        if "intervalSec" in saved:
                            cfg["intervalSec"] = max(1.0, min(30.0, float(saved["intervalSec"] or 1.5)))
                        if "timeoutSec" in saved:
                            cfg["timeoutSec"] = max(0.3, min(5.0, float(saved["timeoutSec"] or 0.85)))
                        if "sirenOnDown" in saved:
                            cfg["sirenOnDown"] = bool(saved["sirenOnDown"])
                        if saved.get("soundProfile") in ("police_wail", "emergency_hilo", "air_raid"):
                            cfg["soundProfile"] = saved["soundProfile"]
                        if isinstance(saved.get("targets"), list) and len(saved["targets"]) >= 1:
                            clean_t = []
                            for idx, t in enumerate(saved["targets"][:8]):
                                if not isinstance(t, dict) or not str(t.get("host") or "").strip():
                                    continue
                                clean_t.append({
                                    "id": str(t.get("id") or f"t{idx+1}")[:24],
                                    "name": str(t.get("name") or t["host"])[:48],
                                    "host": str(t.get("host")).strip()[:120],
                                    "port": max(1, min(65535, int(t.get("port") or 53))),
                                    "provider": str(t.get("provider") or "Custom WAN")[:48],
                                })
                            if clean_t:
                                cfg["targets"] = clean_t
                                state["targets"] = [
                                    {
                                        **t, "online": None, "latencyMs": None, "lossPct": 0.0,
                                        "probes": 0, "okProbes": 0, "lastOkAt": "", "lastError": "", "history": [],
                                    }
                                    for t in clean_t
                                ]
                                state["totalTargets"] = len(clean_t)
                        state["config"] = cfg
                        state["enabled"] = bool(cfg["enabled"])
        except Exception:
            pass

    def _snapshot() -> dict:
        with lock:
            return {
                "ok": True,
                "enabled": state["enabled"],
                "state": state["state"],
                "onlineCount": state["onlineCount"],
                "totalTargets": state["totalTargets"],
                "avgLatencyMs": state["avgLatencyMs"],
                "uptimePct": state["uptimePct"],
                "totalProbes": state["totalProbes"],
                "lastProbeAt": state["lastProbeAt"],
                "downSince": state["downSince"],
                "lastRecoveredAt": state["lastRecoveredAt"],
                "sirenActive": state["sirenActive"],
                "sirenReason": state["sirenReason"],
                "sirenStartedAt": state["sirenStartedAt"],
                "sirenRestoredNotice": state["sirenRestoredNotice"],
                "testAlarmActive": state["testAlarmActive"],
                "silencedBy": state["silencedBy"],
                "silencedAt": state["silencedAt"],
                "targets": [dict(t, history=list(t.get("history") or [])) for t in state["targets"]],
                "outageHistory": list(state["outageHistory"][:30]),
                "config": dict(state["config"]),
            }

    def _emit_notif_and_sse(notif_item: dict | None, snap: dict):
        try:
            broadcast_sse("wan_status", snap)
        except Exception:
            pass
        if notif_item:
            try:
                with db_fn() as conn:
                    record_notification(conn, notif_item)
            except Exception:
                pass

    def run_probe_cycle() -> dict:
        with lock:
            if not state["enabled"]:
                return _snapshot()
            targets_copy = [dict(t) for t in state["targets"]]
            timeout_sec = float(state["config"].get("timeoutSec") or 0.85)
            probe_fn = probe_fn_box["fn"]

        futs = {
            executor.submit(probe_fn, t["host"], int(t.get("port") or 53), timeout_sec): t["id"]
            for t in targets_copy
        }
        results: dict[str, tuple[bool, float | None, str]] = {}
        for fut, tid in futs.items():
            try:
                results[tid] = fut.result(timeout=timeout_sec + 1.2)
            except Exception as exc:
                results[tid] = (False, None, str(exc)[:100])

        now_iso = _now_iso()
        notif_to_emit = None
        should_broadcast = False

        with lock:
            prev_state = state["state"]
            online_cnt = 0
            rtts = []
            for t in state["targets"]:
                ok, rtt, err = results.get(t["id"], (False, None, "timeout"))
                t["probes"] = int(t.get("probes") or 0) + 1
                if ok:
                    online_cnt += 1
                    t["okProbes"] = int(t.get("okProbes") or 0) + 1
                    t["lastOkAt"] = now_iso
                    t["lastError"] = ""
                    if rtt is not None:
                        rtts.append(rtt)
                else:
                    t["lastError"] = err or "Unreachable"
                t["online"] = bool(ok)
                t["latencyMs"] = rtt
                t["lossPct"] = round(((t["probes"] - t["okProbes"]) / max(1, t["probes"])) * 100.0, 1)
                hist = list(t.get("history") or [])
                hist.append(rtt if ok else None)
                t["history"] = hist[-24:]

            total_t = len(state["targets"])
            state["onlineCount"] = online_cnt
            state["totalTargets"] = total_t
            state["avgLatencyMs"] = round(sum(rtts) / len(rtts), 1) if rtts else None
            state["lastProbeAt"] = now_iso
            state["totalProbes"] = int(state["totalProbes"]) + 1

            # Determine overall WAN status
            if online_cnt == 0 and total_t > 0:
                new_state = "down"
                state["consecutiveDown"] = int(state.get("consecutiveDown") or 0) + 1
            elif online_cnt < max(2, (total_t + 1) // 2):
                new_state = "degraded"
                state["consecutiveDown"] = 0
                state["onlineProbes"] = int(state["onlineProbes"]) + 1
            else:
                new_state = "online"
                state["consecutiveDown"] = 0
                state["onlineProbes"] = int(state["onlineProbes"]) + 1

            state["uptimePct"] = round((state["onlineProbes"] / max(1, state["totalProbes"])) * 100.0, 2)
            state["state"] = new_state

            # Instant WAN DOWN transition -> LATCH emergency police siren immediately!
            if new_state == "down" and prev_state != "down":
                state["downSince"] = now_iso
                state["outageHistory"].insert(0, {
                    "id": "wan-" + uuid.uuid4().hex[:8],
                    "downAt": now_iso,
                    "recoveredAt": "",
                    "durationSec": 0,
                    "reason": f"0/{total_t} Global Targets Unreachable (Google, Cloudflare, Quad9, OpenDNS, Level3)",
                })
                state["outageHistory"] = state["outageHistory"][:30]
                if state["config"].get("sirenOnDown", True):
                    state["sirenActive"] = True
                    state["sirenReason"] = f"WAN INTERNET DOWN — 0/{total_t} Global Targets Reachable!"
                    state["sirenStartedAt"] = now_iso
                    state["sirenRestoredNotice"] = False
                should_broadcast = True
                notif_to_emit = {
                    "eventKey": f"wan-down-{now_iso}",
                    "kind": "wan_down",
                    "level": "critical",
                    "title": "🚨 WAN / INTERNET DOWN (0/5 Global Targets)",
                    "body": "External internet connectivity lost across Google (8.8.8.8), Cloudflare (1.1.1.1), Quad9, OpenDNS & Level3! Emergency siren activated.",
                    "targetView": "dashboard",
                }
            elif new_state == "online" and prev_state == "down":
                state["lastRecoveredAt"] = now_iso
                dur = 0
                if state["outageHistory"] and not state["outageHistory"][0].get("recoveredAt"):
                    try:
                        d0 = datetime.fromisoformat(state["outageHistory"][0]["downAt"].replace("Z", "+00:00"))
                        dur = max(1, int((datetime.now(timezone.utc) - d0).total_seconds()))
                    except Exception:
                        dur = 0
                    state["outageHistory"][0]["recoveredAt"] = now_iso
                    state["outageHistory"][0]["durationSec"] = dur
                # CRITICAL: Keep sirenActive latched until operator clicks STOP, but show restored banner!
                if state["sirenActive"] and not state["testAlarmActive"]:
                    state["sirenRestoredNotice"] = True
                should_broadcast = True
                notif_to_emit = {
                    "eventKey": f"wan-up-{now_iso}",
                    "kind": "wan_up",
                    "level": "info",
                    "title": f"✅ WAN / Internet Restored ({online_cnt}/{total_t} Online)",
                    "body": f"External internet connectivity recovered after {dur}s outage (avg {state['avgLatencyMs']} ms).",
                    "targetView": "dashboard",
                }
            elif new_state != prev_state or (state["totalProbes"] % 2 == 0):
                should_broadcast = True

        snap = _snapshot()
        if should_broadcast or notif_to_emit:
            _emit_notif_and_sse(notif_to_emit, snap)
        return snap

    def start_background_monitor():
        if os.environ.get("NORTHSTAR_DISABLE_WAN_WATCHDOG") == "1":
            return
        with lock:
            if started_flag["running"]:
                return
            started_flag["running"] = True

        def _loop():
            time.sleep(2.5)
            _load_cfg_from_db()
            while True:
                try:
                    run_probe_cycle()
                except Exception:
                    pass
                with lock:
                    iv = float(state["config"].get("intervalSec") or 1.5)
                time.sleep(max(1.0, min(30.0, iv)))

        t = threading.Thread(target=_loop, name="northstar-wan-watchdog", daemon=True)
        t.start()

    @app.get("/api/wan/status")
    @signed_in
    def wan_status():
        return jsonify(_snapshot())

    @app.post("/api/wan/probe-now")
    @signed_in
    def wan_probe_now():
        snap = run_probe_cycle()
        return jsonify(snap)

    @app.post("/api/wan/silence")
    @signed_in
    def wan_silence():
        who = _cur_display()
        now_iso = _now_iso()
        with lock:
            state["sirenActive"] = False
            state["testAlarmActive"] = False
            state["sirenRestoredNotice"] = False
            state["silencedBy"] = who
            state["silencedAt"] = now_iso
        snap = _snapshot()
        _emit_notif_and_sse(None, snap)
        return jsonify(snap)

    @app.post("/api/wan/test-alarm")
    @admin_only
    def wan_test_alarm():
        who = _cur_display()
        now_iso = _now_iso()
        with lock:
            state["testAlarmActive"] = True
            state["sirenActive"] = True
            state["sirenRestoredNotice"] = False
            state["sirenStartedAt"] = now_iso
            state["sirenReason"] = f"TEST EMERGENCY SIREN triggered by {who} — Click STOP to silence!"
        snap = _snapshot()
        _emit_notif_and_sse({
            "eventKey": f"wan-test-{uuid.uuid4().hex[:8]}",
            "kind": "wan_down",
            "level": "critical",
            "title": "🚨 TEST: WAN Outage Emergency Police Siren",
            "body": f"Manual test alarm triggered by {who}. Emergency strobe lights & siren will continue until silenced.",
            "targetView": "dashboard",
        }, snap)
        return jsonify(snap)

    @app.put("/api/wan/config")
    @admin_only
    def wan_save_config():
        body = request.get_json(silent=True) or {}
        with lock:
            cfg = dict(state["config"])
            if "enabled" in body:
                cfg["enabled"] = bool(body["enabled"])
                state["enabled"] = cfg["enabled"]
            if "intervalSec" in body:
                cfg["intervalSec"] = max(1.0, min(30.0, float(body["intervalSec"] or 1.5)))
            if "timeoutSec" in body:
                cfg["timeoutSec"] = max(0.3, min(5.0, float(body["timeoutSec"] or 0.85)))
            if "sirenOnDown" in body:
                cfg["sirenOnDown"] = bool(body["sirenOnDown"])
            if body.get("soundProfile") in ("police_wail", "emergency_hilo", "air_raid"):
                cfg["soundProfile"] = body["soundProfile"]
            if isinstance(body.get("targets"), list) and len(body["targets"]) >= 1:
                clean_t = []
                for idx, t in enumerate(body["targets"][:8]):
                    if not isinstance(t, dict) or not str(t.get("host") or "").strip():
                        continue
                    clean_t.append({
                        "id": str(t.get("id") or f"t{idx+1}")[:24],
                        "name": str(t.get("name") or t["host"])[:48],
                        "host": str(t.get("host")).strip()[:120],
                        "port": max(1, min(65535, int(t.get("port") or 53))),
                        "provider": str(t.get("provider") or "Custom WAN")[:48],
                    })
                if clean_t:
                    cfg["targets"] = clean_t
                    state["targets"] = [
                        {
                            **t, "online": None, "latencyMs": None, "lossPct": 0.0,
                            "probes": 0, "okProbes": 0, "lastOkAt": "", "lastError": "", "history": [],
                        }
                        for t in clean_t
                    ]
                    state["totalTargets"] = len(clean_t)
            state["config"] = cfg
        try:
            with db_fn() as conn:
                save_state_doc(conn, "wan_watchdog_cfg", cfg)
        except Exception:
            pass
        snap = _snapshot()
        _emit_notif_and_sse(None, snap)
        return jsonify(snap)

    app.wan_helpers = {
        "wan_status": wan_status,
        "wan_probe_now": wan_probe_now,
        "wan_silence": wan_silence,
        "wan_test_alarm": wan_test_alarm,
        "wan_save_config": wan_save_config,
        "run_probe_cycle": run_probe_cycle,
        "start_background_monitor": start_background_monitor,
        "set_probe_fn": lambda fn: probe_fn_box.__setitem__("fn", fn),
        "reset_state_for_test": lambda: state.update({
            "state": "initializing", "onlineCount": 0, "consecutiveDown": 0,
            "sirenActive": False, "testAlarmActive": False, "sirenRestoredNotice": False,
            "downSince": "", "lastRecoveredAt": "", "outageHistory": [],
            "totalProbes": 0, "onlineProbes": 0,
        }),
    }
    return app.wan_helpers
