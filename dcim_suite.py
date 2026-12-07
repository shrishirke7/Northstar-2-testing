"""Northstar Enterprise Data Center DCIM, Network Topology, Governance & A-to-Z Trace Suite.

Provides persistent, PostgreSQL-safe (app_state key 'dcim_topology') management for:
1. Physical Network & Server Racks (capacity U, power backup, floor/location, U-slot mounted devices,
   live UP/DOWN/STALE health rollup correlated with Northstar assets[]).
2. Port-by-Port Switch / Firewall / Patch Panel Cable & Flow Matrix (RJ45/SFP/PoE ports, native/tagged
   VLANs, destination factory/floor/department/rack/asset/user).
3. Firewall Security Zones & Enterprise VLAN Registry (dual LAN + WiFi + multi-VLAN per department,
   configured switches + rack locations, linked dedicated servers, hop-by-hop travel path).
4. Unified Roles, Firewall Web/Bandwidth Controls & Server/Data Access Quota Governance Matrix
   (with over-permissive audit flagging & automatic correlation with live NAS Shares/Folder ACLs).
5. Pre-Change / Post-Change Config Revision Vault & VLAN Cleanup Planner with real unified diff.
6. A-to-Z End-to-End Trace Engine for any Factory, Department, User, Rack, or VLAN — powering
   Data Center Studio AND deep-linked Trace Modals in Factories, Departments, and Users views.
"""
from __future__ import annotations

import difflib
import re
import secrets
from datetime import datetime, timezone

from flask import jsonify, request, session


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(4)}"


def _clean_str(val, maxlen: int = 240) -> str:
    return str(val or "").strip()[:maxlen]


def _clean_list(vals, maxlen: int = 120) -> list[str]:
    if isinstance(vals, str):
        raw = [x.strip() for x in re.split(r"[,;\n]+", vals) if x.strip()]
    elif isinstance(vals, list):
        raw = [str(x or "").strip() for x in vals if str(x or "").strip()]
    else:
        raw = []
    seen = set()
    out = []
    for item in raw:
        s = item[:maxlen]
        k = s.casefold()
        if k not in seen:
            seen.add(k)
            out.append(s)
    return out


def _clean_int_list(vals, lo: int = 1, hi: int = 4094) -> list[int]:
    if isinstance(vals, str):
        toks = re.findall(r"\d+", vals)
    elif isinstance(vals, list):
        toks = [str(x) for x in vals]
    else:
        toks = []
    out = []
    seen = set()
    for t in toks:
        try:
            n = int(t)
        except Exception:
            continue
        if lo <= n <= hi and n not in seen:
            seen.add(n)
            out.append(n)
    return sorted(out)


def _cur_user() -> str:
    prof = session.get("profile") or {}
    return str(prof.get("username") or prof.get("name") or session.get("user") or "admin").strip() or "admin"


def _default_dcim_doc() -> dict:
    return {
        "racks": [],
        "portLinks": [],
        "zones": [],
        "vlans": [],
        "policies": [],
        "configChanges": [],
        "updatedAt": _now_iso(),
    }


def _compute_config_diff(old_cfg: str, new_cfg: str) -> dict:
    old_lines = str(old_cfg or "").splitlines()
    new_lines = str(new_cfg or "").splitlines()
    diff_lines = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile="OLD Config",
            tofile="NEW Config",
            lineterm="",
            n=2,
        )
    )
    added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))
    return {
        "added": added,
        "removed": removed,
        "changed": bool(added or removed),
        "lines": diff_lines[:350],
    }


def _asset_live_status(a: dict) -> str:
    if not isinstance(a, dict):
        return "Not checked"
    st = str(a.get("ipStatus") or a.get("ip_status") or "").strip()
    if st in ("Online", "Offline", "Stale"):
        return st
    ip = str(a.get("ipAddress") or a.get("ip_address") or "").strip()
    return "Not checked" if ip else "No IP"


def _is_rack_asset(a: dict) -> bool:
    if not isinstance(a, dict):
        return False
    t = str(a.get("type") or "").strip().lower()
    s = str(a.get("subtype") or "").strip().lower()
    return "rack" in t or "rack" in s


def _parse_asset_specs(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    s = str(raw or "").strip()
    if s.startswith("{"):
        try:
            import json
            obj = json.loads(s)
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    return {}


def register_dcim_routes(app, deps: dict):
    db_fn = deps["db"]
    signed_in = deps["signed_in"]
    admin_only = deps["admin_only"]
    get_state_doc = deps["get_state_doc"]
    save_state_doc = deps["save_state_doc"]

    def _load_dcim(conn) -> dict:
        raw = get_state_doc(conn, "dcim_topology", _default_dcim_doc())
        if not isinstance(raw, dict):
            raw = _default_dcim_doc()
        for k in ("racks", "portLinks", "zones", "vlans", "policies", "configChanges"):
            if not isinstance(raw.get(k), list):
                raw[k] = []
        return raw

    def _load_workspace_context(conn) -> dict:
        assets = get_state_doc(conn, "assets", [])
        if not isinstance(assets, list):
            assets = []
        departments = get_state_doc(conn, "departments", [])
        if not isinstance(departments, list):
            departments = []
        manual_users = get_state_doc(conn, "manual_users", [])
        if not isinstance(manual_users, list):
            manual_users = []
        factories_cfg = get_state_doc(conn, "factories_config", {})
        settings = get_state_doc(conn, "settings", {})
        nas_doc = get_state_doc(conn, "infra_nas", {})
        if not isinstance(nas_doc, dict):
            nas_doc = {}

        # Factories catalog
        fac_map = {}
        def _add_fac(code, name=""):
            c = str(code or "").strip()
            if not c or c.lower() in ("all", "all sites", "all factories", "-"):
                return
            k = c.casefold()
            if k not in fac_map:
                fac_map[k] = {"code": c, "name": str(name or c).strip() or c}
            elif name and fac_map[k]["name"] == fac_map[k]["code"]:
                fac_map[k]["name"] = str(name).strip()

        if isinstance(factories_cfg, dict):
            for f in (factories_cfg.get("factories") or factories_cfg.get("list") or []):
                if isinstance(f, dict):
                    _add_fac(f.get("code") or f.get("id") or f.get("name"), f.get("name") or "")
                elif isinstance(f, str):
                    _add_fac(f)
        for d in departments:
            if isinstance(d, dict):
                _add_fac(d.get("site") or d.get("factory"))
            elif isinstance(d, (list, tuple)) and len(d) >= 2:
                _add_fac(d[6] if len(d) >= 7 and d[6] else d[1])
        for a in assets:
            if isinstance(a, dict):
                _add_fac(a.get("site") or a.get("factory"))
        for u in manual_users:
            if isinstance(u, dict):
                _add_fac(u.get("site") or u.get("factory"))

        # Departments catalog
        dept_rows = []
        dept_names = set()
        for d in departments:
            if isinstance(d, dict):
                nm = str(d.get("name") or d.get("department") or "").strip()
                fc = str(d.get("site") or d.get("factory") or "").strip()
            elif isinstance(d, (list, tuple)) and d:
                nm = str(d[0] or "").strip()
                fc = str((d[6] if len(d) >= 7 and d[6] else (d[1] if len(d) >= 2 else "")) or "").strip()
            else:
                continue
            if nm:
                dept_names.add(nm)
                dept_rows.append({"name": nm, "factory": fc})
        for u in manual_users:
            if isinstance(u, dict):
                dp = str(u.get("department") or u.get("dept") or "").strip()
                if dp:
                    dept_names.add(dp)

        # Users catalog
        user_rows = []
        seen_u = set()
        for u in manual_users:
            if not isinstance(u, dict):
                continue
            uname = str(u.get("username") or u.get("id") or u.get("name") or "").strip()
            if not uname or uname.casefold() in seen_u:
                continue
            seen_u.add(uname.casefold())
            user_rows.append({
                "username": uname,
                "name": str(u.get("name") or uname),
                "department": str(u.get("department") or u.get("dept") or "").strip(),
                "factory": str(u.get("site") or u.get("factory") or "").strip(),
                "role": str(u.get("role") or "Employee"),
                "ipAddress": str(u.get("ip_address") or u.get("ipAddress") or "").strip(),
            })

        # Cascading Asset Catalog: Primary Category -> Sub-Category -> Specific Assets[]
        asset_by_tag = {}
        cat_tree = {}
        for a in assets:
            if not isinstance(a, dict):
                continue
            tag = str(a.get("tag") or "").strip()
            if tag:
                asset_by_tag[tag.casefold()] = a
            ptype = str(a.get("type") or "Other").strip() or "Other"
            stype = str(a.get("subtype") or "General").strip() or "General"
            cat_tree.setdefault(ptype, {}).setdefault(stype, []).append({
                "tag": tag,
                "name": str(a.get("name") or tag or "Unnamed"),
                "type": ptype,
                "subtype": stype,
                "site": str(a.get("site") or a.get("factory") or ""),
                "dept": str(a.get("dept") or a.get("department") or ""),
                "owner": str(a.get("owner") or a.get("assignedTo") or a.get("user") or ""),
                "ipAddress": str(a.get("ipAddress") or a.get("ip_address") or ""),
                "macAddress": str(a.get("macAddress") or a.get("mac_address") or ""),
                "status": _asset_live_status(a),
                "specs": _parse_asset_specs(a.get("specs")),
            })

        return {
            "assets": assets,
            "assetByTag": asset_by_tag,
            "assetCatalog": {
                k: {sk: sorted(sv, key=lambda x: x["name"].lower()) for sk, sv in sorted(v.items())}
                for k, v in sorted(cat_tree.items())
            },
            "factories": sorted(fac_map.values(), key=lambda x: x["code"].lower()),
            "departments": sorted(dept_names, key=str.lower),
            "departmentRows": dept_rows,
            "users": sorted(user_rows, key=lambda x: x["username"].lower()),
            "nasShares": list(nas_doc.get("shares") or []),
            "nasFolderPolicies": dict(nas_doc.get("folderPolicies") or {}),
            "settings": settings if isinstance(settings, dict) else {},
        }

    def _enrich_rack(rack: dict, asset_by_tag: dict, port_links: list) -> dict:
        r = dict(rack)
        rid = r.get("id") or ""
        devs = []
        up_cnt = 0
        down_cnt = 0
        stale_cnt = 0
        u_used = 0
        rack_ports = [p for p in port_links if p.get("rackId") == rid]
        for idx, d in enumerate(r.get("mountedDevices") or []):
            if not isinstance(d, dict):
                continue
            item = dict(d)
            tag = str(item.get("assetTag") or "").strip()
            linked = asset_by_tag.get(tag.casefold()) if tag else None
            st = _asset_live_status(linked) if linked else str(item.get("manualStatus") or "Not checked")
            if st == "Online":
                up_cnt += 1
            elif st == "Offline":
                down_cnt += 1
            elif st == "Stale":
                stale_cnt += 1
            u_h = max(1, int(item.get("uHeight") or 1))
            u_used += u_h
            # Correlate live port counts for this mounted device
            d_ports = [
                p for p in rack_ports
                if (tag and str(p.get("deviceAssetTag") or "").casefold() == tag.casefold())
                or (item.get("label") and str(p.get("deviceLabel") or "").casefold() == str(item.get("label")).casefold())
            ]
            item["slotIndex"] = idx + 1
            item["liveStatus"] = st
            item["ipAddress"] = str((linked or {}).get("ipAddress") or (linked or {}).get("ip_address") or item.get("ipAddress") or "")
            item["assetName"] = str((linked or {}).get("name") or item.get("label") or tag or f"Device #{idx + 1}")
            item["assetType"] = str((linked or {}).get("type") or "")
            item["assetSubtype"] = str((linked or {}).get("subtype") or "")
            item["mappedPorts"] = len(d_ports)
            item["livePortsUp"] = sum(1 for p in d_ports if str(p.get("status") or "").lower() == "up")
            item["livePortsDown"] = sum(1 for p in d_ports if str(p.get("status") or "").lower() == "down")
            devs.append(item)
        devs.sort(key=lambda x: -int(x.get("uStart") or 0))
        r["mountedDevices"] = devs
        r["deviceCount"] = len(devs)
        r["devicesOnline"] = up_cnt
        r["devicesOffline"] = down_cnt
        r["devicesStale"] = stale_cnt
        r["usedU"] = u_used
        r["capacityU"] = max(4, int(r.get("capacityU") or 42))
        r["mappedPortsCount"] = len(rack_ports)
        r["livePortsUp"] = sum(1 for p in rack_ports if str(p.get("status") or "").lower() == "up")
        r["livePortsDown"] = sum(1 for p in rack_ports if str(p.get("status") or "").lower() == "down")
        if not devs:
            # Fall back to rack asset ping status if linked
            l_rack = asset_by_tag.get(str(r.get("assetTag") or "").casefold()) if r.get("assetTag") else None
            r["healthStatus"] = _asset_live_status(l_rack) if l_rack else "Empty / Ready"
        elif down_cnt > 0 and up_cnt == 0:
            r["healthStatus"] = "Offline"
        elif down_cnt > 0:
            r["healthStatus"] = "Degraded"
        elif up_cnt > 0:
            r["healthStatus"] = "Online"
        else:
            r["healthStatus"] = "Standby"
        return r

    def _sync_rack_assets_into_view(racks: list, assets: list) -> list:
        """Auto-surface any 'Server / Network Rack' asset that hasn't been manually registered as a DCIM rack yet."""
        out = list(racks)
        linked_tags = {str(r.get("assetTag") or "").casefold() for r in out if r.get("assetTag")}
        linked_codes = {str(r.get("code") or "").casefold() for r in out if r.get("code")}
        for a in assets:
            if not _is_rack_asset(a):
                continue
            tag = str(a.get("tag") or "").strip()
            if not tag or tag.casefold() in linked_tags or tag.casefold() in linked_codes:
                continue
            sp = _parse_asset_specs(a.get("specs"))
            cap_raw = str(sp.get("rackUnits") or "42").upper().replace("U", "").strip()
            try:
                cap_u = max(4, int(cap_raw))
            except Exception:
                cap_u = 42
            out.append({
                "id": f"rack-asset-{re.sub(r'[^a-z0-9]+', '-', tag.lower()).strip('-')}",
                "code": str(sp.get("rackNo") or tag),
                "name": str(a.get("name") or tag),
                "rackType": str(a.get("subtype") or "Network Rack"),
                "factory": str(a.get("site") or a.get("factory") or ""),
                "floor": str(sp.get("floorLocation") or a.get("dept") or ""),
                "room": str(sp.get("room") or ""),
                "capacityU": cap_u,
                "powerBackup": str(sp.get("powerBackup") or "Online UPS"),
                "upsAssetTag": str(sp.get("linkedUps") or ""),
                "pduCount": int(sp.get("pduCount") or 1) if str(sp.get("pduCount") or "").isdigit() else 1,
                "cooling": str(sp.get("coolingType") or "Fan Tray"),
                "assetTag": tag,
                "mountedDevices": [],
                "autoFromAsset": True,
                "notes": str(sp.get("otherSpecs") or ""),
            })
        return out

    def _enrich_overview(doc: dict, ctx: dict) -> dict:
        asset_by_tag = ctx["assetByTag"]
        port_links = doc["portLinks"]
        all_racks_raw = _sync_rack_assets_into_view(doc["racks"], ctx["assets"])
        racks_out = [_enrich_rack(r, asset_by_tag, port_links) for r in all_racks_raw]
        rack_by_id = {r["id"]: r for r in racks_out}
        # Map deviceAssetTag -> rack summary so VLANs/Switches show their exact Rack & Floor Location!
        dev_to_rack = {}
        for r in racks_out:
            for md in (r.get("mountedDevices") or []):
                tg = str(md.get("assetTag") or "").strip().casefold()
                if tg:
                    dev_to_rack[tg] = {
                        "rackId": r["id"],
                        "rackCode": r.get("code") or r.get("name"),
                        "floor": r.get("floor") or "",
                        "room": r.get("room") or "",
                        "uStart": md.get("uStart") or 0,
                        "factory": r.get("factory") or "",
                    }

        zones_out = []
        zone_by_id = {}
        for z in doc["zones"]:
            zo = dict(z)
            fw = asset_by_tag.get(str(zo.get("firewallAssetTag") or "").casefold())
            zo["firewallName"] = str((fw or {}).get("name") or zo.get("firewallAssetTag") or "Unlinked Firewall")
            zo["firewallStatus"] = _asset_live_status(fw) if fw else "Not checked"
            zo["vlanCount"] = sum(1 for v in doc["vlans"] if v.get("zoneId") == zo.get("id"))
            zones_out.append(zo)
            zone_by_id[zo.get("id")] = zo

        vlans_out = []
        for v in doc["vlans"]:
            vo = dict(v)
            zn = zone_by_id.get(vo.get("zoneId"))
            vo["zoneName"] = str((zn or {}).get("name") or vo.get("zoneName") or "Unassigned Zone")
            fw = asset_by_tag.get(str(vo.get("firewallAssetTag") or (zn or {}).get("firewallAssetTag") or "").casefold())
            vo["firewallName"] = str((fw or {}).get("name") or vo.get("firewallAssetTag") or "")
            sw_details = []
            for stg in (vo.get("switchAssetTags") or []):
                sa = asset_by_tag.get(str(stg).casefold())
                rk = dev_to_rack.get(str(stg).casefold())
                sw_details.append({
                    "tag": stg,
                    "name": str((sa or {}).get("name") or stg),
                    "ipAddress": str((sa or {}).get("ipAddress") or (sa or {}).get("ip_address") or ""),
                    "status": _asset_live_status(sa) if sa else "Not checked",
                    "site": str((sa or {}).get("site") or (rk or {}).get("factory") or ""),
                    "location": " · ".join(x for x in [(rk or {}).get("rackCode"), (rk or {}).get("floor"), (sa or {}).get("dept")] if x) or "Location not set",
                    "rackId": (rk or {}).get("rackId") or "",
                })
            vo["switchesDetail"] = sw_details
            srv_details = []
            for stg in (vo.get("serverAssetTags") or []):
                sa = asset_by_tag.get(str(stg).casefold())
                rk = dev_to_rack.get(str(stg).casefold())
                srv_details.append({
                    "tag": stg,
                    "name": str((sa or {}).get("name") or stg),
                    "type": str((sa or {}).get("type") or "Server"),
                    "subtype": str((sa or {}).get("subtype") or ""),
                    "ipAddress": str((sa or {}).get("ipAddress") or (sa or {}).get("ip_address") or ""),
                    "status": _asset_live_status(sa) if sa else "Not checked",
                    "rackCode": (rk or {}).get("rackCode") or "",
                })
            vo["serversDetail"] = srv_details
            vo["mappedPortCount"] = sum(
                1 for p in port_links
                if int(p.get("nativeVlanId") or 0) == int(vo.get("vlanId") or -1)
                or int(vo.get("vlanId") or -1) in (p.get("allowedVlanIds") or [])
            )
            vlans_out.append(vo)
        vlans_out.sort(key=lambda x: (int(x.get("vlanId") or 0), str(x.get("name") or "").lower()))

        ports_out = []
        for p in port_links:
            po = dict(p)
            rk = rack_by_id.get(po.get("rackId"))
            po["rackCode"] = str((rk or {}).get("code") or po.get("rackCode") or "")
            drk = rack_by_id.get(po.get("destRackId"))
            po["destRackCode"] = str((drk or {}).get("code") or "")
            da = asset_by_tag.get(str(po.get("destAssetTag") or "").casefold())
            po["destAssetName"] = str((da or {}).get("name") or po.get("destAssetTag") or "")
            ports_out.append(po)
        ports_out.sort(key=lambda x: (str(x.get("rackCode") or ""), str(x.get("deviceLabel") or ""), int(x.get("portNumber") or 0)))

        policies_out = []
        for pol in doc["policies"]:
            p = dict(pol)
            la = asset_by_tag.get(str(p.get("assetTag") or "").casefold())
            p["assetName"] = str((la or {}).get("name") or p.get("assetTag") or "")
            p["assetType"] = str((la or {}).get("type") or "")
            policies_out.append(p)

        changes_out = []
        for ch in doc["configChanges"]:
            c = dict(ch)
            c["diff"] = _compute_config_diff(c.get("oldConfig") or "", c.get("newConfig") or "")
            rk = rack_by_id.get(c.get("rackId"))
            c["rackCode"] = str((rk or {}).get("code") or "")
            la = asset_by_tag.get(str(c.get("assetTag") or "").casefold())
            c["assetName"] = str((la or {}).get("name") or c.get("assetTag") or "")
            changes_out.append(c)
        changes_out.sort(key=lambda x: str(x.get("updatedAt") or x.get("createdAt") or ""), reverse=True)

        # Automated Access Sanity & Infrastructure Health Alerts!
        alerts = []
        for r in racks_out:
            if r["devicesOffline"] > 0:
                down_names = [d["assetName"] for d in r["mountedDevices"] if d["liveStatus"] == "Offline"]
                alerts.append({
                    "severity": "critical",
                    "kind": "rack_offline",
                    "title": f"Rack {r.get('code')} ({r.get('factory') or 'Site'} · {r.get('floor') or 'Floor'}) has {r['devicesOffline']} OFFLINE device(s)",
                    "detail": ", ".join(down_names[:5]),
                    "rackId": r["id"],
                })
        for p in policies_out:
            if str(p.get("reviewStatus") or "").lower() in ("over_permissive", "review_needed"):
                alerts.append({
                    "severity": "warning",
                    "kind": "policy_review",
                    "title": f"Policy Audit Flag: {p.get('name')} ({p.get('reviewStatus')})",
                    "detail": p.get("reviewNote") or f"Applies to {', '.join(p.get('departments') or [p.get('factory') or p.get('scope') or 'All'])}",
                    "policyId": p["id"],
                })
        mapped_depts = {d.casefold() for v in vlans_out for d in (v.get("departments") or [])}
        unmapped_depts = [d for d in ctx["departments"] if d.casefold() not in mapped_depts]
        if unmapped_depts and vlans_out:
            alerts.append({
                "severity": "info",
                "kind": "unmapped_depts",
                "title": f"{len(unmapped_depts)} department(s) have no VLAN allotted yet",
                "detail": ", ".join(unmapped_depts[:8]) + ("…" if len(unmapped_depts) > 8 else ""),
            })
        planned_chgs = [c for c in changes_out if c.get("status") in ("planned", "in_progress")]
        if planned_chgs:
            alerts.append({
                "severity": "info",
                "kind": "planned_changes",
                "title": f"{len(planned_chgs)} Rack / VLAN Config Change(s) Planned or In Progress",
                "detail": ", ".join(c.get("title") or "Change" for c in planned_chgs[:4]),
            })

        kpis = {
            "totalRacks": len(racks_out),
            "racksOnline": sum(1 for r in racks_out if r["healthStatus"] == "Online"),
            "racksDegraded": sum(1 for r in racks_out if r["healthStatus"] == "Degraded"),
            "racksOffline": sum(1 for r in racks_out if r["healthStatus"] == "Offline"),
            "totalZones": len(zones_out),
            "totalVlans": len(vlans_out),
            "activeVlans": sum(1 for v in vlans_out if v.get("status", "active") == "active"),
            "plannedVlans": sum(1 for v in vlans_out if v.get("status") == "planned"),
            "totalPortsMapped": len(ports_out),
            "livePortsUp": sum(1 for p in ports_out if str(p.get("status") or "").lower() == "up"),
            "totalPolicies": len(policies_out),
            "flaggedPolicies": sum(1 for p in policies_out if str(p.get("reviewStatus") or "").lower() in ("over_permissive", "review_needed")),
            "totalConfigChanges": len(changes_out),
            "plannedChanges": len(planned_chgs),
        }

        return {
            "ok": True,
            "kpis": kpis,
            "racks": racks_out,
            "portLinks": ports_out,
            "zones": zones_out,
            "vlans": vlans_out,
            "policies": policies_out,
            "configChanges": changes_out,
            "auditAlerts": alerts,
            "assetCatalog": ctx["assetCatalog"],
            "factories": ctx["factories"],
            "departments": ctx["departments"],
            "users": ctx["users"],
            "nasShares": [
                {
                    "id": s.get("id"),
                    "name": s.get("name"),
                    "shareType": s.get("shareType"),
                    "factory": s.get("factory") or "",
                    "department": s.get("department") or "",
                    "quotaGb": s.get("quotaGb") or 0,
                    "path": s.get("path") or "",
                    "acls": s.get("acls") or [],
                }
                for s in ctx["nasShares"]
            ],
        }

    # =========================================================================
    # OVERVIEW & CRUD ROUTES
    # =========================================================================

    @app.get("/api/dcim/overview")
    @signed_in
    def dcim_overview():
        with db_fn() as conn:
            doc = _load_dcim(conn)
            ctx = _load_workspace_context(conn)
        return jsonify(**_enrich_overview(doc, ctx))

    @app.post("/api/dcim/racks")
    @admin_only
    def dcim_upsert_rack():
        body = request.get_json(silent=True) or {}
        code = _clean_str(body.get("code") or body.get("name"), 48)
        name = _clean_str(body.get("name") or code, 100)
        if not code:
            return jsonify(error="Rack code / number is required (e.g. RACK-123)."), 400
        mounted_in = body.get("mountedDevices") or []
        mounted_clean = []
        if isinstance(mounted_in, list):
            for md in mounted_in:
                if not isinstance(md, dict):
                    continue
                lbl = _clean_str(md.get("label") or md.get("assetTag"), 80)
                if not lbl and not md.get("assetTag"):
                    continue
                mounted_clean.append({
                    "id": _clean_str(md.get("id") or _new_id("md"), 32),
                    "assetTag": _clean_str(md.get("assetTag"), 64),
                    "label": lbl or _clean_str(md.get("assetTag"), 64),
                    "deviceRole": _clean_str(md.get("deviceRole") or "Access Switch", 40),
                    "uStart": max(1, min(60, int(md.get("uStart") or 1))),
                    "uHeight": max(1, min(16, int(md.get("uHeight") or 1))),
                    "totalPorts": max(0, min(128, int(md.get("totalPorts") or 24))),
                    "uplinkPorts": max(0, min(16, int(md.get("uplinkPorts") or 4))),
                    "manualStatus": _clean_str(md.get("manualStatus"), 20),
                    "notes": _clean_str(md.get("notes"), 240),
                })

        with db_fn() as conn:
            doc = _load_dcim(conn)
            rid = _clean_str(body.get("id"), 64)
            racks = list(doc["racks"])
            existing = next((r for r in racks if rid and r.get("id") == rid), None)
            if not existing:
                rid = rid if (rid and not rid.startswith("rack-asset-")) else _new_id("rack")
            rec = {
                "id": rid,
                "code": code,
                "name": name,
                "rackType": _clean_str(body.get("rackType") or "Network Rack", 48),
                "factory": _clean_str(body.get("factory"), 48),
                "floor": _clean_str(body.get("floor"), 64),
                "room": _clean_str(body.get("room"), 64),
                "capacityU": max(4, min(60, int(body.get("capacityU") or 42))),
                "powerBackup": _clean_str(body.get("powerBackup") or "Online UPS + Dual PDU", 80),
                "upsAssetTag": _clean_str(body.get("upsAssetTag"), 64),
                "pduCount": max(0, min(12, int(body.get("pduCount") or 2))),
                "cooling": _clean_str(body.get("cooling") or "AC + Dual Fan Tray", 80),
                "assetTag": _clean_str(body.get("assetTag"), 64),
                "mountedDevices": mounted_clean,
                "notes": _clean_str(body.get("notes"), 600),
                "createdAt": (existing or {}).get("createdAt") or _now_iso(),
                "updatedAt": _now_iso(),
                "updatedBy": _cur_user(),
            }
            if existing:
                racks = [rec if r.get("id") == rid else r for r in racks]
            else:
                racks.append(rec)
            doc["racks"] = racks
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, rack=rec), 201

    @app.delete("/api/dcim/racks/<rack_id>")
    @admin_only
    def dcim_delete_rack(rack_id):
        with db_fn() as conn:
            doc = _load_dcim(conn)
            doc["racks"] = [r for r in doc["racks"] if r.get("id") != rack_id]
            doc["portLinks"] = [p for p in doc["portLinks"] if p.get("rackId") != rack_id]
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, deleted=rack_id)

    @app.post("/api/dcim/ports")
    @admin_only
    def dcim_upsert_port():
        body = request.get_json(silent=True) or {}
        items = body.get("ports") if isinstance(body.get("ports"), list) else [body]
        saved = []
        with db_fn() as conn:
            doc = _load_dcim(conn)
            links = list(doc["portLinks"])
            for item in items:
                if not isinstance(item, dict):
                    continue
                rack_id = _clean_str(item.get("rackId"), 64)
                port_no = max(1, min(128, int(item.get("portNumber") or 1)))
                dev_tag = _clean_str(item.get("deviceAssetTag"), 64)
                dev_lbl = _clean_str(item.get("deviceLabel") or dev_tag or "Switch", 80)
                if not rack_id and not dev_tag:
                    return jsonify(error="rackId or deviceAssetTag is required for a port mapping."), 400
                pid = _clean_str(item.get("id"), 64)
                existing = next(
                    (
                        x for x in links
                        if (pid and x.get("id") == pid)
                        or (
                            x.get("rackId") == rack_id
                            and str(x.get("deviceLabel") or "").casefold() == dev_lbl.casefold()
                            and int(x.get("portNumber") or 0) == port_no
                        )
                    ),
                    None,
                )
                pid = existing["id"] if existing else (pid or _new_id("prt"))
                rec = {
                    "id": pid,
                    "rackId": rack_id,
                    "deviceAssetTag": dev_tag,
                    "deviceLabel": dev_lbl,
                    "portNumber": port_no,
                    "portLabel": _clean_str(item.get("portLabel") or f"Port {port_no}", 32),
                    "portType": _clean_str(item.get("portType") or "RJ45 Access", 40),
                    "mode": _clean_str(item.get("mode") or "access", 20).lower(),
                    "nativeVlanId": int(item.get("nativeVlanId") or 0),
                    "allowedVlanIds": _clean_int_list(item.get("allowedVlanIds") or []),
                    "status": _clean_str(item.get("status") or "up", 20).lower(),
                    "speed": _clean_str(item.get("speed") or "1G", 24),
                    "destFactory": _clean_str(item.get("destFactory"), 48),
                    "destFloor": _clean_str(item.get("destFloor"), 64),
                    "destDepartment": _clean_str(item.get("destDepartment"), 64),
                    "destRackId": _clean_str(item.get("destRackId"), 64),
                    "destDeviceLabel": _clean_str(item.get("destDeviceLabel"), 96),
                    "destAssetTag": _clean_str(item.get("destAssetTag"), 64),
                    "destUser": _clean_str(item.get("destUser"), 64),
                    "patchJack": _clean_str(item.get("patchJack"), 48),
                    "cableTag": _clean_str(item.get("cableTag"), 48),
                    "notes": _clean_str(item.get("notes"), 300),
                    "updatedAt": _now_iso(),
                    "updatedBy": _cur_user(),
                }
                if existing:
                    links = [rec if x.get("id") == pid else x for x in links]
                else:
                    links.append(rec)
                saved.append(rec)
            doc["portLinks"] = links
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, port=saved[0] if len(saved) == 1 else None, ports=saved), 201

    @app.delete("/api/dcim/ports/<port_id>")
    @admin_only
    def dcim_delete_port(port_id):
        with db_fn() as conn:
            doc = _load_dcim(conn)
            doc["portLinks"] = [p for p in doc["portLinks"] if p.get("id") != port_id]
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, deleted=port_id)

    @app.post("/api/dcim/zones")
    @admin_only
    def dcim_upsert_zone():
        body = request.get_json(silent=True) or {}
        name = _clean_str(body.get("name"), 64)
        if not name:
            return jsonify(error="Firewall Zone name is required (e.g. LAN, DMZ, WiFi, CCTV)."), 400
        with db_fn() as conn:
            doc = _load_dcim(conn)
            zones = list(doc["zones"])
            zid = _clean_str(body.get("id"), 64)
            existing = next((z for z in zones if zid and z.get("id") == zid), None)
            zid = existing["id"] if existing else (zid or _new_id("zn"))
            rec = {
                "id": zid,
                "name": name,
                "firewallAssetTag": _clean_str(body.get("firewallAssetTag"), 64),
                "interfaceName": _clean_str(body.get("interfaceName"), 48),
                "factory": _clean_str(body.get("factory"), 48),
                "securityLevel": _clean_str(body.get("securityLevel") or "Trusted", 32),
                "description": _clean_str(body.get("description"), 300),
                "updatedAt": _now_iso(),
                "updatedBy": _cur_user(),
            }
            if existing:
                zones = [rec if z.get("id") == zid else z for z in zones]
            else:
                zones.append(rec)
            doc["zones"] = zones
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, zone=rec), 201

    @app.delete("/api/dcim/zones/<zone_id>")
    @admin_only
    def dcim_delete_zone(zone_id):
        with db_fn() as conn:
            doc = _load_dcim(conn)
            doc["zones"] = [z for z in doc["zones"] if z.get("id") != zone_id]
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, deleted=zone_id)

    @app.post("/api/dcim/vlans")
    @admin_only
    def dcim_upsert_vlan():
        body = request.get_json(silent=True) or {}
        try:
            vlan_id = int(body.get("vlanId") or 0)
        except Exception:
            vlan_id = 0
        if not (1 <= vlan_id <= 4094):
            return jsonify(error="VLAN ID must be between 1 and 4094."), 400
        name = _clean_str(body.get("name") or f"VLAN-{vlan_id}", 80)
        with db_fn() as conn:
            doc = _load_dcim(conn)
            vlans = list(doc["vlans"])
            vid = _clean_str(body.get("id"), 64)
            existing = next((v for v in vlans if vid and v.get("id") == vid), None)
            vid = existing["id"] if existing else (vid or _new_id("vlan"))
            rec = {
                "id": vid,
                "vlanId": vlan_id,
                "name": name,
                "medium": _clean_str(body.get("medium") or "LAN", 32),
                "wifiSsid": _clean_str(body.get("wifiSsid"), 64),
                "subnet": _clean_str(body.get("subnet"), 48),
                "gateway": _clean_str(body.get("gateway"), 48),
                "dhcpRange": _clean_str(body.get("dhcpRange"), 64),
                "firewallAssetTag": _clean_str(body.get("firewallAssetTag"), 64),
                "zoneId": _clean_str(body.get("zoneId"), 64),
                "factory": _clean_str(body.get("factory"), 48),
                "departments": _clean_list(body.get("departments") or []),
                "switchAssetTags": _clean_list(body.get("switchAssetTags") or []),
                "serverAssetTags": _clean_list(body.get("serverAssetTags") or []),
                "travelPath": _clean_str(body.get("travelPath"), 500),
                "status": _clean_str(body.get("status") or "active", 24).lower(),
                "notes": _clean_str(body.get("notes"), 500),
                "updatedAt": _now_iso(),
                "updatedBy": _cur_user(),
            }
            if existing:
                vlans = [rec if v.get("id") == vid else v for v in vlans]
            else:
                vlans.append(rec)
            doc["vlans"] = vlans
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, vlan=rec), 201

    @app.delete("/api/dcim/vlans/<vlan_rec_id>")
    @admin_only
    def dcim_delete_vlan(vlan_rec_id):
        with db_fn() as conn:
            doc = _load_dcim(conn)
            doc["vlans"] = [v for v in doc["vlans"] if v.get("id") != vlan_rec_id]
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, deleted=vlan_rec_id)

    @app.post("/api/dcim/policies")
    @admin_only
    def dcim_upsert_policy():
        body = request.get_json(silent=True) or {}
        name = _clean_str(body.get("name"), 120)
        if not name:
            return jsonify(error="Policy name is required."), 400
        with db_fn() as conn:
            doc = _load_dcim(conn)
            pols = list(doc["policies"])
            pid = _clean_str(body.get("id"), 64)
            existing = next((p for p in pols if pid and p.get("id") == pid), None)
            pid = existing["id"] if existing else (pid or _new_id("pol"))
            code = _clean_str(body.get("code") or (existing or {}).get("code") or f"POL-{len(pols) + 1:03d}", 32)
            rec = {
                "id": pid,
                "code": code,
                "name": name,
                "policyCategory": _clean_str(body.get("policyCategory") or "firewall_web", 32).lower(),
                "scope": _clean_str(body.get("scope") or "department", 24).lower(),
                "factory": _clean_str(body.get("factory"), 48),
                "departments": _clean_list(body.get("departments") or []),
                "users": _clean_list(body.get("users") or []),
                "vlanIds": _clean_int_list(body.get("vlanIds") or []),
                "assetTag": _clean_str(body.get("assetTag"), 64),
                # Firewall / Web / Bandwidth params
                "sourceZone": _clean_str(body.get("sourceZone"), 64),
                "destZone": _clean_str(body.get("destZone"), 64),
                "action": _clean_str(body.get("action") or "ALLOW", 24).upper(),
                "allowedWebsites": _clean_str(body.get("allowedWebsites"), 600),
                "blockedWebsites": _clean_str(body.get("blockedWebsites"), 600),
                "bandwidthDownMbps": max(0.0, min(100000.0, float(body.get("bandwidthDownMbps") or 0))),
                "bandwidthUpMbps": max(0.0, min(100000.0, float(body.get("bandwidthUpMbps") or 0))),
                "portsServices": _clean_str(body.get("portsServices"), 300),
                "schedule": _clean_str(body.get("schedule") or "24x7", 48),
                # Server / Data / Role params
                "serverPathOrApp": _clean_str(body.get("serverPathOrApp"), 240),
                "accessLevel": _clean_str(body.get("accessLevel") or "Read / Write", 48),
                "quotaGb": max(0.0, min(1000000.0, float(body.get("quotaGb") or 0))),
                "usbPolicy": _clean_str(body.get("usbPolicy") or "Standard", 32),
                "remoteAccess": _clean_str(body.get("remoteAccess") or "None", 48),
                # Audit / Governance review
                "reviewStatus": _clean_str(body.get("reviewStatus") or "approved", 32).lower(),
                "reviewNote": _clean_str(body.get("reviewNote"), 400),
                "notes": _clean_str(body.get("notes"), 600),
                "updatedAt": _now_iso(),
                "updatedBy": _cur_user(),
            }
            if existing:
                pols = [rec if p.get("id") == pid else p for p in pols]
            else:
                pols.append(rec)
            doc["policies"] = pols
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, policy=rec), 201

    @app.delete("/api/dcim/policies/<pol_id>")
    @admin_only
    def dcim_delete_policy(pol_id):
        with db_fn() as conn:
            doc = _load_dcim(conn)
            doc["policies"] = [p for p in doc["policies"] if p.get("id") != pol_id]
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, deleted=pol_id)

    @app.post("/api/dcim/config-changes")
    @admin_only
    def dcim_upsert_config_change():
        body = request.get_json(silent=True) or {}
        title = _clean_str(body.get("title"), 140)
        if not title:
            return jsonify(error="Change title is required (e.g. Rack-123 VLAN Cleanup)."), 400
        old_cfg = str(body.get("oldConfig") or "")[:50000]
        new_cfg = str(body.get("newConfig") or "")[:50000]
        with db_fn() as conn:
            doc = _load_dcim(conn)
            chgs = list(doc["configChanges"])
            cid = _clean_str(body.get("id"), 64)
            existing = next((c for c in chgs if cid and c.get("id") == cid), None)
            cid = existing["id"] if existing else (cid or _new_id("chg"))
            rec = {
                "id": cid,
                "title": title,
                "changeType": _clean_str(body.get("changeType") or "VLAN Cleanup", 40),
                "status": _clean_str(body.get("status") or "planned", 24).lower(),
                "factory": _clean_str(body.get("factory"), 48),
                "rackId": _clean_str(body.get("rackId"), 64),
                "assetTag": _clean_str(body.get("assetTag"), 64),
                "departments": _clean_list(body.get("departments") or []),
                "oldConfig": old_cfg,
                "newConfig": new_cfg,
                "auditNotes": _clean_str(body.get("auditNotes"), 1200),
                "createdAt": (existing or {}).get("createdAt") or _now_iso(),
                "updatedAt": _now_iso(),
                "updatedBy": _cur_user(),
            }
            if existing:
                chgs = [rec if c.get("id") == cid else c for c in chgs]
            else:
                chgs.append(rec)
            doc["configChanges"] = chgs
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        rec_out = dict(rec)
        rec_out["diff"] = _compute_config_diff(old_cfg, new_cfg)
        return jsonify(ok=True, change=rec_out), 201

    @app.delete("/api/dcim/config-changes/<chg_id>")
    @admin_only
    def dcim_delete_config_change(chg_id):
        with db_fn() as conn:
            doc = _load_dcim(conn)
            doc["configChanges"] = [c for c in doc["configChanges"] if c.get("id") != chg_id]
            doc["updatedAt"] = _now_iso()
            save_state_doc(conn, "dcim_topology", doc)
        return jsonify(ok=True, deleted=chg_id)

    # =========================================================================
    # A-TO-Z END-TO-END TRACE ENGINE (FACTORY / DEPARTMENT / USER / RACK / VLAN)
    # =========================================================================

    @app.get("/api/dcim/trace")
    @signed_in
    def dcim_trace():
        scope = str(request.args.get("scope") or "factory").strip().lower()
        target = str(request.args.get("target") or "").strip()
        factory_hint = str(request.args.get("factory") or "").strip()
        if scope not in ("factory", "department", "user", "rack", "vlan"):
            return jsonify(error="scope must be factory, department, user, rack, or vlan."), 400
        if not target:
            return jsonify(error="target parameter is required."), 400

        with db_fn() as conn:
            doc = _load_dcim(conn)
            ctx = _load_workspace_context(conn)
        ov = _enrich_overview(doc, ctx)
        t_low = target.casefold()
        f_low = factory_hint.casefold()

        # Resolve user -> (factory, department, username) so User trace inherits Factory + Dept + VLANs + Direct rules!
        user_obj = None
        eff_factory = factory_hint
        eff_dept = ""
        if scope == "factory":
            eff_factory = target
        elif scope == "department":
            eff_dept = target
        elif scope == "user":
            user_obj = next(
                (u for u in ctx["users"] if u["username"].casefold() == t_low or u["name"].casefold() == t_low),
                {"username": target, "name": target, "department": "", "factory": factory_hint, "role": "Employee", "ipAddress": ""},
            )
            eff_factory = user_obj.get("factory") or factory_hint
            eff_dept = user_obj.get("department") or ""

        ef_low = eff_factory.casefold()
        ed_low = eff_dept.casefold()

        def _fac_ok(val: str) -> bool:
            v = str(val or "").strip().casefold()
            return (not ef_low) or (not v) or (v == ef_low)

        # 1. Matching VLANs (supports MULTIPLE VLANs per department: LAN + WiFi + Server + Audit!)
        if scope == "vlan":
            try:
                vnum = int(target)
            except Exception:
                vnum = -1
            m_vlans = [v for v in ov["vlans"] if v.get("vlanId") == vnum or v.get("id") == target or str(v.get("name") or "").casefold() == t_low]
        elif scope == "rack":
            rack_obj = next((r for r in ov["racks"] if r["id"] == target or str(r.get("code") or "").casefold() == t_low), None)
            rack_dev_tags = {str(d.get("assetTag") or "").casefold() for d in ((rack_obj or {}).get("mountedDevices") or []) if d.get("assetTag")}
            rack_port_vlans = {int(p.get("nativeVlanId") or 0) for p in ov["portLinks"] if p.get("rackId") == (rack_obj or {}).get("id")}
            for p in ov["portLinks"]:
                if p.get("rackId") == (rack_obj or {}).get("id"):
                    rack_port_vlans.update(p.get("allowedVlanIds") or [])
            m_vlans = [
                v for v in ov["vlans"]
                if v.get("vlanId") in rack_port_vlans
                or any(str(st).casefold() in rack_dev_tags for st in (v.get("switchAssetTags") or []))
                or str(v.get("firewallAssetTag") or "").casefold() in rack_dev_tags
            ]
        elif scope == "factory":
            m_vlans = [v for v in ov["vlans"] if str(v.get("factory") or "").casefold() == ef_low]
        else:
            # department or user -> all VLANs allotted to that department (matching factory if specified)
            m_vlans = [
                v for v in ov["vlans"]
                if ed_low and any(d.casefold() == ed_low for d in (v.get("departments") or [])) and _fac_ok(v.get("factory") or "")
            ]

        m_vlan_ids = {int(v.get("vlanId") or 0) for v in m_vlans}
        m_sw_tags = {str(st).casefold() for v in m_vlans for st in (v.get("switchAssetTags") or []) if st}
        m_srv_tags = {str(st).casefold() for v in m_vlans for st in (v.get("serverAssetTags") or []) if st}
        m_zone_ids = {v.get("zoneId") for v in m_vlans if v.get("zoneId")}
        m_fw_tags = {str(v.get("firewallAssetTag") or "").casefold() for v in m_vlans if v.get("firewallAssetTag")}

        # 2. Matching Port Links
        if scope == "rack":
            rack_id_sel = (next((r["id"] for r in ov["racks"] if r["id"] == target or str(r.get("code") or "").casefold() == t_low), ""))
            m_ports = [p for p in ov["portLinks"] if p.get("rackId") == rack_id_sel or p.get("destRackId") == rack_id_sel]
        elif scope == "vlan":
            m_ports = [p for p in ov["portLinks"] if int(p.get("nativeVlanId") or 0) in m_vlan_ids or bool(set(p.get("allowedVlanIds") or []) & m_vlan_ids)]
        elif scope == "factory":
            fac_rack_ids = {r["id"] for r in ov["racks"] if str(r.get("factory") or "").casefold() == ef_low}
            m_ports = [p for p in ov["portLinks"] if p.get("rackId") in fac_rack_ids or str(p.get("destFactory") or "").casefold() == ef_low]
        elif scope == "department":
            m_ports = [
                p for p in ov["portLinks"]
                if (str(p.get("destDepartment") or "").casefold() == ed_low and _fac_ok(p.get("destFactory") or ""))
                or (int(p.get("nativeVlanId") or 0) in m_vlan_ids)
            ]
        else:
            # user: direct user ports OR user's asset ports OR user's dept ports
            u_low = (user_obj or {}).get("username", target).casefold()
            u_asset_tags = {
                str(a.get("tag") or "").casefold()
                for a in ctx["assets"]
                if isinstance(a, dict)
                and any(str(a.get(k) or "").strip().casefold() in (u_low, (user_obj or {}).get("name", "").casefold()) for k in ("owner", "assignedTo", "user"))
            }
            m_ports = [
                p for p in ov["portLinks"]
                if str(p.get("destUser") or "").casefold() == u_low
                or str(p.get("destAssetTag") or "").casefold() in u_asset_tags
                or (ed_low and str(p.get("destDepartment") or "").casefold() == ed_low and _fac_ok(p.get("destFactory") or ""))
            ]

        m_rack_ids = {p.get("rackId") for p in m_ports if p.get("rackId")} | {p.get("destRackId") for p in m_ports if p.get("destRackId")}
        for v in m_vlans:
            for sd in (v.get("switchesDetail") or []):
                if sd.get("rackId"):
                    m_rack_ids.add(sd["rackId"])

        # 3. Matching Racks
        if scope == "rack":
            m_racks = [r for r in ov["racks"] if r["id"] == target or str(r.get("code") or "").casefold() == t_low]
        elif scope == "factory":
            m_racks = [r for r in ov["racks"] if str(r.get("factory") or "").casefold() == ef_low or r["id"] in m_rack_ids]
        else:
            m_racks = [
                r for r in ov["racks"]
                if r["id"] in m_rack_ids
                or any(str(d.get("assetTag") or "").casefold() in (m_sw_tags | m_srv_tags | m_fw_tags) for d in (r.get("mountedDevices") or []))
            ]

        # 4. Matching Firewall Zones
        if scope == "factory":
            m_zones = [z for z in ov["zones"] if str(z.get("factory") or "").casefold() == ef_low or z["id"] in m_zone_ids]
        else:
            m_zones = [z for z in ov["zones"] if z["id"] in m_zone_ids or str(z.get("firewallAssetTag") or "").casefold() in m_fw_tags]

        # 5. Matching Policies (Firewall/Web/Bandwidth + Server/Data/Quota + Role Security — direct + inherited!)
        m_policies = []
        for p in ov["policies"]:
            sc = str(p.get("scope") or "").lower()
            pf = str(p.get("factory") or "").casefold()
            p_depts = {d.casefold() for d in (p.get("departments") or [])}
            p_users = {u.casefold() for u in (p.get("users") or [])}
            p_vlans = set(p.get("vlanIds") or [])
            hit = False
            if sc == "global":
                hit = True
            elif scope == "factory":
                hit = (pf == ef_low) or bool(p_vlans & m_vlan_ids)
            elif scope == "department":
                hit = (ed_low in p_depts and _fac_ok(pf)) or (sc == "factory" and pf == ef_low) or bool(p_vlans & m_vlan_ids)
            elif scope == "user":
                u_low = (user_obj or {}).get("username", target).casefold()
                hit = (
                    u_low in p_users
                    or (ed_low and ed_low in p_depts and _fac_ok(pf))
                    or (sc == "factory" and pf == ef_low)
                    or bool(p_vlans & m_vlan_ids)
                )
            elif scope == "vlan":
                hit = bool(p_vlans & m_vlan_ids)
            elif scope == "rack":
                r_tags = {str(d.get("assetTag") or "").casefold() for r in m_racks for d in (r.get("mountedDevices") or []) if d.get("assetTag")}
                hit = str(p.get("assetTag") or "").casefold() in r_tags or bool(p_vlans & m_vlan_ids)
            if hit:
                m_policies.append(p)

        # 6. Live Correlated NAS Shares & Subfolder Policies (Data Server Quotas + Read/Write ACLs!)
        m_nas_access = []
        fp_map = ctx["nasFolderPolicies"]
        for sh in ctx["nasShares"]:
            sid = sh.get("id") or ""
            sh_fac = str(sh.get("factory") or "").casefold()
            sh_dept = str(sh.get("department") or "").casefold()
            sh_acls = sh.get("acls") or []
            matched_reason = []
            if scope == "factory" and (sh_fac == ef_low or str(sh.get("name") or "").casefold() == ef_low):
                matched_reason.append(f"Factory Share ({sh.get('name')})")
            elif scope in ("department", "user"):
                if ed_low and (sh_dept == ed_low or any(str(a.get("principal") or "").casefold() == ed_low for a in sh_acls)):
                    matched_reason.append(f"Department ACL ({eff_dept})")
                if scope == "user":
                    u_low = (user_obj or {}).get("username", target).casefold()
                    if any(
                        str(a.get("principal") or "").casefold() == u_low
                        or u_low in {str(x).casefold() for x in (a.get("memberUsers") or [])}
                        for a in sh_acls
                    ):
                        matched_reason.append(f"Direct/Member Share Access ({u_low})")
            # Also check subfolder folderPolicies inside this share
            sub_hits = []
            for k, pol in fp_map.items():
                if not isinstance(pol, dict) or not k.startswith(f"{sid}::"):
                    continue
                rel = pol.get("relPath") or k.split("::", 1)[1]
                pacls = pol.get("acls") or []
                u_low = (user_obj or {}).get("username", target).casefold() if scope == "user" else ""
                for a in pacls:
                    pr = str(a.get("principal") or "").casefold()
                    mems = {str(x).casefold() for x in (a.get("memberUsers") or [])}
                    if (
                        (scope == "factory" and sh_fac == ef_low)
                        or (scope == "department" and ed_low and pr == ed_low)
                        or (scope == "user" and (pr == u_low or u_low in mems or (ed_low and pr == ed_low)))
                    ):
                        sub_hits.append({
                            "relPath": rel,
                            "level": a.get("level") or "read",
                            "principal": a.get("principal") or "",
                            "quotaGb": pol.get("quotaGb") or 0,
                            "hiddenAbe": bool(pol.get("hideFromUnauthorized", True)),
                        })
                        break
            if matched_reason or sub_hits:
                m_nas_access.append({
                    "shareId": sid,
                    "shareName": sh.get("name"),
                    "shareType": sh.get("shareType") or "company",
                    "path": sh.get("path") or "",
                    "quotaGb": sh.get("quotaGb") or 0,
                    "factoryRootReadOnly": bool(sh.get("factoryRootReadOnly")),
                    "matchedVia": matched_reason,
                    "subfolderPolicies": sub_hits,
                })

        # 7. Matching Hardware Assets (Servers, Switches, Firewalls, User PCs/Laptops/Printers)
        m_assets = []
        for a in ctx["assets"]:
            if not isinstance(a, dict):
                continue
            tag_l = str(a.get("tag") or "").casefold()
            af = str(a.get("site") or a.get("factory") or "").casefold()
            ad = str(a.get("dept") or a.get("department") or "").casefold()
            ao = " ".join(str(a.get(k) or "") for k in ("owner", "assignedTo", "user")).casefold()
            take = False
            if scope == "factory":
                take = af == ef_low
            elif scope == "department":
                take = (ad == ed_low and _fac_ok(af)) or tag_l in (m_sw_tags | m_srv_tags)
            elif scope == "user":
                u_low = (user_obj or {}).get("username", target).casefold()
                n_low = (user_obj or {}).get("name", target).casefold()
                take = (u_low and u_low in ao) or (n_low and n_low in ao) or tag_l in m_srv_tags
            elif scope == "rack":
                r_tags = {str(d.get("assetTag") or "").casefold() for r in m_racks for d in (r.get("mountedDevices") or []) if d.get("assetTag")}
                r_own = {str(r.get("assetTag") or "").casefold() for r in m_racks if r.get("assetTag")}
                take = tag_l in (r_tags | r_own)
            elif scope == "vlan":
                take = tag_l in (m_sw_tags | m_srv_tags | m_fw_tags)
            if take:
                m_assets.append({
                    "tag": a.get("tag") or "",
                    "name": a.get("name") or a.get("tag") or "",
                    "type": a.get("type") or "",
                    "subtype": a.get("subtype") or "",
                    "site": a.get("site") or a.get("factory") or "",
                    "dept": a.get("dept") or a.get("department") or "",
                    "owner": a.get("owner") or a.get("assignedTo") or "",
                    "ipAddress": a.get("ipAddress") or a.get("ip_address") or "",
                    "status": _asset_live_status(a),
                })

        # 8. Matching Config Revisions
        m_changes = [
            c for c in ov["configChanges"]
            if (scope == "rack" and c.get("rackId") in {r["id"] for r in m_racks})
            or (scope == "factory" and str(c.get("factory") or "").casefold() == ef_low)
            or (scope in ("department", "user") and ed_low and any(d.casefold() == ed_low for d in (c.get("departments") or [])))
            or (c.get("rackId") in {r["id"] for r in m_racks})
        ]

        # 9. Printable Markdown Handoff Summary
        md_lines = [
            f"# Northstar A-to-Z Infrastructure Trace — {scope.upper()}: {target}",
            f"- **Generated:** {_now_iso()}",
            f"- **Factory:** {eff_factory or 'All'} | **Department:** {eff_dept or 'All'}",
            f"- **Summary:** {len(m_racks)} Rack(s) · {len(m_zones)} Firewall Zone(s) · {len(m_vlans)} VLAN(s) · {len(m_ports)} Switch Port Link(s) · {len(m_policies)} Policy Rule(s) · {len(m_nas_access)} NAS/Data Share(s) · {len(m_assets)} Hardware Asset(s)",
            "",
            "## Allotted VLANs (LAN / WiFi / Server)",
        ]
        for v in m_vlans:
            sw_txt = ", ".join(f"{s['name']} ({s['location']})" for s in (v.get("switchesDetail") or [])) or "—"
            md_lines.append(f"- **VLAN {v['vlanId']} ({v['name']})** [{v['medium']}{(' · SSID: ' + v['wifiSsid']) if v.get('wifiSsid') else ''}] · Subnet `{v.get('subnet') or '—'}` · Zone `{v.get('zoneName')}` · Switches: {sw_txt}")
        if not m_vlans:
            md_lines.append("- None mapped yet.")
        md_lines.append("\n## Switch Port & Cable Flow")
        for p in m_ports:
            md_lines.append(f"- **{p.get('rackCode') or 'Rack'} / {p.get('deviceLabel')} Port {p.get('portNumber')}** ({p.get('portType')}, VLAN {p.get('nativeVlanId') or 'Trunk'}, {str(p.get('status') or '').upper()}) → {p.get('destFloor') or '—'} / {p.get('destDepartment') or '—'} / {p.get('destDeviceLabel') or p.get('destAssetName') or '—'}")
        if not m_ports:
            md_lines.append("- None mapped yet.")
        md_lines.append("\n## Roles, Firewall Web/Bandwidth & Server Policies")
        for pol in m_policies:
            bw = f"BW {pol.get('bandwidthDownMbps') or 0}/{pol.get('bandwidthUpMbps') or 0} Mbps" if (pol.get("bandwidthDownMbps") or pol.get("bandwidthUpMbps")) else ""
            web = f"Allow: {pol.get('allowedWebsites') or '—'} | Block: {pol.get('blockedWebsites') or '—'}" if pol.get("policyCategory") == "firewall_web" else f"Access: {pol.get('accessLevel')} · Quota: {pol.get('quotaGb') or 'Unlimited'} GB · Path: {pol.get('serverPathOrApp') or '—'}"
            md_lines.append(f"- **[{pol.get('code')}] {pol.get('name')}** ({pol.get('action')}, {pol.get('reviewStatus')}) — {web} {bw}")

        return jsonify(
            ok=True,
            scope=scope,
            target=target,
            factory=eff_factory,
            department=eff_dept,
            user=user_obj,
            racks=m_racks,
            zones=m_zones,
            vlans=m_vlans,
            portLinks=m_ports,
            policies=m_policies,
            nasAccess=m_nas_access,
            assets=m_assets,
            configChanges=m_changes,
            handoffMarkdown="\n".join(md_lines),
        )

    app.dcim_helpers = {
        "dcim_overview": dcim_overview,
        "dcim_upsert_rack": dcim_upsert_rack,
        "dcim_delete_rack": dcim_delete_rack,
        "dcim_upsert_port": dcim_upsert_port,
        "dcim_delete_port": dcim_delete_port,
        "dcim_upsert_zone": dcim_upsert_zone,
        "dcim_delete_zone": dcim_delete_zone,
        "dcim_upsert_vlan": dcim_upsert_vlan,
        "dcim_delete_vlan": dcim_delete_vlan,
        "dcim_upsert_policy": dcim_upsert_policy,
        "dcim_delete_policy": dcim_delete_policy,
        "dcim_upsert_config_change": dcim_upsert_config_change,
        "dcim_delete_config_change": dcim_delete_config_change,
        "dcim_trace": dcim_trace,
    }
    return app.dcim_helpers
