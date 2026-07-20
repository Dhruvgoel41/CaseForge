import os
import re
import subprocess
import uuid
import asyncio
import json
import threading
import time as _time
from datetime import datetime
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, BackgroundTasks
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parent / ".env")

app = FastAPI(title="CaseForge")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount(
    "/static",
    StaticFiles(directory="frontend"),
    name="static"
)

SESSIONS = {}
UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)


def _cleanup_old_sessions():
    while True:
        _time.sleep(3600)
        cutoff = _time.time() - 86400
        to_delete = []
        for sid, s in list(SESSIONS.items()):
            created = s.get("created_at", 0)
            if created and created < cutoff:
                to_delete.append(sid)
                for f in UPLOAD_DIR.glob(f"{sid}_*"):
                    try:
                        f.unlink()
                    except Exception:
                        pass
        for sid in to_delete:
            SESSIONS.pop(sid, None)
        if to_delete:
            print(f"[cleanup] Removed "
                  f"{len(to_delete)} old sessions")


_cleanup_thread = threading.Thread(
    target=_cleanup_old_sessions, daemon=True
)
_cleanup_thread.start()


@app.get("/")
async def root():
    return FileResponse("frontend/index.html")


@app.post("/api/analyze")
async def analyze(
    background_tasks: BackgroundTasks,
    log_files: list[UploadFile] = File(None)
):
    session_id = str(uuid.uuid4())[:8]
    SESSIONS[session_id] = {
        "status":     "starting",
        "progress":   0,
        "message":    "Uploading files...",
        "report":     None,
        "error":      None,
        "created_at": _time.time(),
    }

    evtx_paths = []
    waf_paths  = []
    dns_paths  = []

    if log_files:
        for i, f in enumerate(log_files):
            if not f or not f.filename:
                continue
            content = await f.read()
            if not content:
                continue

            # Save with a generic extension first for detection
            ext = Path(f.filename).suffix.lower() or ".log"
            path = str(UPLOAD_DIR / f"{session_id}_upload_{i}{ext}")
            with open(path, "wb") as out:
                out.write(content)

            file_size_mb = len(content) / (1024 * 1024)
            if file_size_mb > 500:
                os.remove(path)
                return JSONResponse(
                    {"error": f"{f.filename} is too large "
                              f"({file_size_mb:.0f}MB). Max 500MB."},
                    status_code=400
                )

            from pipeline.file_detector import detect_file_type
            result = detect_file_type(path)

            if not result["valid"]:
                os.remove(path)
                return JSONResponse(
                    {"error": f"{f.filename}: "
                              f"{result.get('message') or result.get('reason', 'Unsupported file format')}"},
                    status_code=400
                )

            file_type = result["type"]
            if file_type in ("evtx", "evtx_csv"):
                evtx_paths.append(path)
            elif file_type in ("waf", "waf_csv"):
                waf_paths.append(path)
            elif file_type == "dns":
                dns_paths.append(path)
            else:
                os.remove(path)
                return JSONResponse(
                    {"error": f"{f.filename}: unrecognised log type '{file_type}'. "
                              "Supported: .evtx, Nginx/Apache .log, DNS .log, CSV"},
                    status_code=400
                )

    if not evtx_paths and not waf_paths and not dns_paths:
        return JSONResponse(
            {"error": "No valid files uploaded. "
                      "Supported: .evtx, Nginx/Apache .log, DNS .log, CSV"},
            status_code=400
        )

    background_tasks.add_task(
        run_pipeline,
        session_id,
        evtx_paths,
        waf_paths,
        dns_paths
    )

    return {"session_id": session_id}


RULE_TO_EID_MAP = {
    "log cleared": "1102",
    "rdp login": "4624",
    "admin user remote": "4624",
    "brute force": "4625",
    "explicit credential": "4648",
    "privilege": "4672",
    "process creation": "4688",
    "scheduled task": "4698",
    "new service": "7045",
    "user account created": "4720",
    "powershell": "4104",
    "pass-the-hash": "4624",
    "lsass": "4656",
    "kerberoasting": "4769",
    "dcsync": "4662",
}


async def run_pipeline(
    session_id:  str,
    evtx_paths:  list,
    waf_paths:   list,
    dns_paths:   list = None
):
    def update(progress, message):
        SESSIONS[session_id]["progress"] = progress
        SESSIONS[session_id]["message"]  = message
        SESSIONS[session_id]["status"]   = "running"
        print(f"[{session_id}] {progress}% {message}")

    try:
        from pipeline.router import route
        from pipeline.drain3_engine import compress
        from pipeline.sigma_engine import (
            run_chainsaw, simulate_chainsaw
        )
        from pipeline.sigma_lite import run_sigma_lite
        from pipeline.scenario_engine import (
            evaluate_stream_scenarios
        )
        from pipeline.correlation_engine import run_correlation
        from pipeline.triage_agent import run_triage
        from pipeline.phi4_rca import generate_rca

        import heapq
        from pipeline.evtx_parser import parse_evtx
        from pipeline.waf_parser import parse_waf

        evtx_streams = [
            parse_evtx(p) for p in evtx_paths
        ]
        waf_streams  = [
            parse_waf(p) for p in waf_paths
        ]

        def _ts_key(e):
            ts = e.get("ts", "unknown")
            return ts if ts != "unknown" \
                else "9999-12-31T23:59:59Z"

        dns_paths = dns_paths or []
        from pipeline.dns_parser import parse_dns
        dns_streams = [parse_dns(p) for p in dns_paths]

        all_streams = evtx_streams + waf_streams + dns_streams
        if len(all_streams) == 1:
            merged_events = all_streams[0]
        else:
            merged_events = heapq.merge(
                *all_streams, key=_ts_key
            )

        total_evtx = len(evtx_paths)
        total_waf  = len(waf_paths)
        print(f"[{session_id}] Merging "
              f"{total_evtx} evtx + "
              f"{total_waf} waf files")

        update(10, "Parsing log files...")
        templates = compress(merged_events)

        if len(templates) == 0:
            SESSIONS[session_id]["status"]  = "error"
            SESSIONS[session_id]["error"]   = (
                "No valid log data found in uploaded file. "
                "Please upload a real Windows Event Log (.evtx) "
                "or Nginx/Apache web access log (.log)."
            )
            SESSIONS[session_id]["message"] = "Invalid file"
            return

        templates_path = str(
            UPLOAD_DIR / f"{session_id}_templates.json"
        )
        with open(templates_path, "w") as f:
            json.dump(templates, f)

        update(30, "Running CaseForge detection rules...")
        sigma_hits = []
        try:
            chainsaw_bin = "./chainsaw/chainsaw"
            if os.path.isfile(chainsaw_bin):
                for ep in evtx_paths:
                    hits = run_chainsaw(ep, chainsaw_bin, "./sigma-rules/rules/windows/")
                    sigma_hits.extend(hits)
            else:
                print(f"[chainsaw] binary not found: {chainsaw_bin} — using simulation")
            if not sigma_hits and evtx_paths:
                sigma_hits = simulate_chainsaw(evtx_paths[0], templates)
        except Exception as _ce:
            print(f"[{session_id}] Chainsaw skipped: {_ce}")
            sigma_hits = []

        update(50, "Running custom detection rules...")
        lite_hits = []
        lite_path = str(UPLOAD_DIR / f"{session_id}_sigma_lite.json")

        # Build merged event stream: evtx + waf + dns
        all_rule_streams = []
        if evtx_paths:
            all_rule_streams += [parse_evtx(p) for p in evtx_paths]
        if waf_paths:
            from pipeline.waf_parser import parse_waf as _pw
            all_rule_streams += [_pw(p) for p in waf_paths]
        if dns_paths:
            from pipeline.dns_parser import parse_dns as _pd
            all_rule_streams += [_pd(p) for p in dns_paths]

        if all_rule_streams:
            import heapq as _hq2
            if len(all_rule_streams) == 1:
                all_rule_events = all_rule_streams[0]
            else:
                all_rule_events = _hq2.merge(
                    *all_rule_streams, key=_ts_key
                )
            lite_hits = run_sigma_lite(
                all_rule_events, output_path=lite_path
            )

        # Ensure lite_path file always exists for downstream consumers
        if not os.path.exists(lite_path):
            with open(lite_path, "w") as f:
                json.dump([], f)

        all_hits = sigma_hits + lite_hits

        # Deduplicate Chainsaw vs sigma_lite overlaps: two hits on the same
        # EID + system + minute window are the same event detected twice.
        # Keep the higher-confidence hit (sigma_lite wins when it has conditions).
        def _dedup_key(hit):
            eid = ""
            raw = hit.get("sample_raw", "")
            if raw:
                m = re.search(r'"EventID"\s*:\s*"?(\d+)"?', raw)
                if m:
                    eid = m.group(1)
            system = (hit.get("systems", ["unknown"]) or ["unknown"])[0]
            ts = hit.get("first_seen", hit.get("ts", ""))[:16]
            return f"{eid}|{system}|{ts}"

        seen_dedup: dict = {}
        deduped_hits: list = []
        for _hit in all_hits:
            _key = _dedup_key(_hit)
            if not _key or _key == "||":
                deduped_hits.append(_hit)
                continue
            if _key in seen_dedup:
                _existing_idx = seen_dedup[_key]
                if _hit.get("confidence", 0) > deduped_hits[_existing_idx].get("confidence", 0):
                    deduped_hits[_existing_idx] = _hit
            else:
                seen_dedup[_key] = len(deduped_hits)
                deduped_hits.append(_hit)

        if len(all_hits) != len(deduped_hits):
            print(f"[{session_id}] Dedup: {len(all_hits)} → {len(deduped_hits)} "
                  f"({len(all_hits) - len(deduped_hits)} duplicates removed)")
        all_hits = deduped_hits

        sigma_path = str(
            UPLOAD_DIR / f"{session_id}_sigma_hits.json"
        )
        with open(sigma_path, "w") as f:
            json.dump(all_hits, f)

        update(60, "Running behavioral scenarios...")
        scenario_path = str(
            UPLOAD_DIR / f"{session_id}_scenario_hits.json"
        )
        try:
            scenario_hits = evaluate_stream_scenarios(
                sigma_hits_path=lite_path if lite_hits else sigma_path,
                waf_hits_path=sigma_path,
                output_path=scenario_path,
            )
        except Exception as _se:
            print(f"[{session_id}] Scenario engine failed: {_se}")
            scenario_hits = []

        # Ensure scenario_path file always exists for run_correlation
        if not os.path.exists(scenario_path):
            with open(scenario_path, "w") as f:
                json.dump([], f)

        update(65, "Correlating cross-source evidence...")
        corr_path     = str(UPLOAD_DIR / f"{session_id}_correlation.json")
        timeline_path = str(UPLOAD_DIR / f"{session_id}_timeline.json")

        # Re-parse log files to pass raw event stream for richer IP correlation.
        # Each file is wrapped individually so one failure doesn't abort the rest.
        from pipeline.evtx_parser import parse_evtx as _parse_evtx
        from pipeline.waf_parser  import parse_waf  as _parse_waf
        _raw_events = []
        for _ep in evtx_paths:
            try:
                _raw_events.extend(list(_parse_evtx(_ep)))
            except Exception as _e:
                print(f"[{session_id}] Raw reparse skipped ({_ep}): {_e}")
        for _wp in waf_paths:
            try:
                _raw_events.extend(list(_parse_waf(_wp)))
            except Exception as _e:
                print(f"[{session_id}] WAF reparse skipped ({_wp}): {_e}")
        try:
            from pipeline.dns_parser import parse_dns as _pdns
            for _dp in (dns_paths or []):
                try:
                    _raw_events.extend(list(_pdns(_dp)))
                except Exception as _e:
                    print(f"[{session_id}] DNS reparse skipped ({_dp}): {_e}")
        except ImportError:
            pass

        # Save parsed events for the "Download Parsed Logs" export.
        # Strip the `raw` XML field to keep file size manageable.
        _events_path = str(UPLOAD_DIR / f"{session_id}_events.json")
        try:
            _export_events = []
            for _ev in (_raw_events or []):
                _clean = {k: v for k, v in _ev.items() if k != "raw"}
                _export_events.append(_clean)
            with open(_events_path, "w") as _ef:
                json.dump(_export_events, _ef)
            print(f"[{session_id}] Saved {len(_export_events):,} parsed events")
        except Exception as _ee:
            print(f"[{session_id}] Could not save events: {_ee}")

        try:
            run_correlation(
                sigma_lite_path=lite_path if lite_hits else sigma_path,
                sigma_path=sigma_path,
                waf_hits_path=sigma_path,
                scenario_path=scenario_path,
                corr_output=corr_path,
                timeline_output=timeline_path,
                raw_events=_raw_events or None,
            )
        except Exception as _cre:
            print(f"[{session_id}] Correlation failed: {_cre}")

        update(70, "Running triage agent...")
        triage_path = str(
            UPLOAD_DIR / f"{session_id}_triage.txt"
        )
        try:
            run_triage(
                templates_path=templates_path,
                sigma_path=sigma_path,
                output_path=triage_path,
                corr_path=corr_path,
                timeline_path=timeline_path,
            )
        except Exception as _te:
            print(f"[{session_id}] Triage failed: {_te}")

        # Ensure triage_path file always exists for generate_rca
        if not os.path.exists(triage_path):
            with open(triage_path, "w") as f:
                f.write("Triage unavailable.")

        update(85, "Generating RCA with AI...")
        rca_path = str(
            UPLOAD_DIR / f"{session_id}_rca.json"
        )
        report = generate_rca(
            triage_context_path=triage_path,
            templates_path=templates_path,
            sigma_hits_path=sigma_path,
            output_path=rca_path,
            session_id=session_id
        )

        if "error" in report:
            report["note"]         = "Demo report loaded"
            report["generated_at"] = datetime.utcnow().isoformat()
            report["model"]        = "demo-backup"

        try:
            with open(sigma_path) as f:
                all_sigma = json.load(f)
            enriched_hits = []
            for hit in all_sigma:
                enriched = dict(hit)
                eid = None
                rule_name = hit.get("rule_name", "")
                for k, v in RULE_TO_EID_MAP.items():
                    if k.lower() in rule_name.lower():
                        eid = v
                        break
                if not eid and hit.get("sample_raw"):
                    import re as _re2
                    m = _re2.search(
                        r'"EventID":\s*"?(\d+)"?',
                        hit.get("sample_raw", "")
                    )
                    if m:
                        eid = m.group(1)
                if eid:
                    enriched["event_id"] = eid
                enriched["proof"] = (
                    f"Detected by {hit.get('source', 'unknown')} "
                    f"rule '{rule_name}'. "
                    f"Found {hit.get('count', 0)} occurrence(s) "
                    f"on systems: "
                    f"{', '.join(hit.get('systems', []))}"
                )
                enriched_hits.append(enriched)
            report["detection_hits"] = enriched_hits
        except Exception:
            report["detection_hits"] = []

        EID_NAMES = {
            "4624":"Successful Logon","4625":"Failed Logon",
            "4648":"Logon with Explicit Credentials",
            "4662":"DS Object Access (DCSync)","4672":"Special Privileges Assigned",
            "4688":"Process Creation","4698":"Scheduled Task Created",
            "4699":"Scheduled Task Deleted","4719":"Audit Policy Changed",
            "4720":"User Account Created","4726":"User Account Deleted",
            "4728":"Member Added to Security Group",
            "4732":"Member Added to Local Group",
            "4657":"Registry Value Modified",
            "4769":"Kerberos Service Ticket","4776":"NTLM Authentication",
            "5007":"Defender Config Changed","5136":"AD Object Modified",
            "5140":"Network Share Accessed","7045":"New Service Installed",
            "1102":"Security Audit Log Cleared","4104":"PowerShell Script Block",
            "1":"Process Created (Sysmon)","3":"Network Connection (Sysmon)",
            "10":"Process Access (Sysmon)","25":"Process Tampering (Sysmon)",
        }
        try:
            with open(templates_path) as f:
                tmpl = json.load(f)
            critical_events = []
            for t in tmpl:
                sev = t.get("top_severity","")
                if sev in ["critical","high","medium"]:
                    meta = t.get("sample_metadata",{}) or {}
                    edata = meta.get("EventData",{}) or {}
                    pattern = t.get("template","")
                    eid_m = __import__("re").search(r"EID=(\w+)", pattern)
                    eid = eid_m.group(1) if eid_m else ""
                    ch_m = __import__("re").search(r"CHANNEL=([^|]+)", pattern)
                    channel = ch_m.group(1).strip() if ch_m else ""
                    label = EID_NAMES.get(eid, pattern) if eid else pattern
                    _user   = edata.get("SubjectUserName") or meta.get("User","")
                    _ip     = edata.get("IpAddress","")
                    _cmd    = edata.get("CommandLine","")
                    # Build a sample_raw object from the stored sample_metadata
                    _raw_obj = {"Event": {"System": meta, "EventData": edata}} if meta else None
                    critical_events.append({
                        "pattern":    pattern,
                        "label":      label,
                        "eid":        eid,
                        "channel":    channel,
                        "count":      t.get("count",0),
                        "severity":   sev,
                        "first_seen": t.get("first_seen","unknown"),
                        "last_seen":  t.get("last_seen","unknown"),
                        "systems":    [meta.get("Computer","unknown")] if meta else [],
                        "z_score":    t.get("z_score",0),
                        "is_anomalous": t.get("is_anomalous",False),
                        "user":       _user,
                        "src_ip":     _ip,
                        "cmdline":    _cmd,
                        "users":      [_user] if _user else [],
                        "src_ips":    [_ip]   if _ip   else [],
                        "cmdlines":   [_cmd]  if _cmd  else [],
                        "sample_raw": _raw_obj,
                    })
            # merge sigma_lite hits into timeline
            sl_path = str(UPLOAD_DIR / f"{session_id}_sigma_lite.json")
            try:
                with open(sl_path) as f:
                    sl_hits = json.load(f)
                for h in sl_hits:
                    pattern = h.get("rule_name","")
                    channel = h.get("channel","")
                    users   = h.get("usernames",[])
                    cmds    = h.get("cmdlines",[])
                    ips     = list({*h.get("src_ips",[]), *h.get("host_ips",[])})
                    # Parse sample_raw to extract structured event fields for the modal
                    _sr = h.get("sample_raw","")
                    _raw_obj = None
                    if _sr:
                        try:
                            _raw_obj = json.loads(_sr)
                        except Exception:
                            _raw_obj = None
                    critical_events.append({
                        "pattern":    pattern,
                        "label":      pattern,
                        "eid":        "",
                        "channel":    channel,
                        "count":      h.get("count",0),
                        "severity":   h.get("severity","medium"),
                        "first_seen": h.get("first_seen","unknown"),
                        "last_seen":  h.get("last_seen","unknown"),
                        "systems":    h.get("systems",[]),
                        "z_score":    0,
                        "is_anomalous": False,
                        "user":       users[0] if users else "",
                        "src_ip":     ips[0]   if ips   else "",
                        "cmdline":    cmds[0]   if cmds  else "",
                        "users":      users,
                        "src_ips":    ips,
                        "cmdlines":   cmds,
                        "sample_raw": _raw_obj,
                    })
            except Exception:
                pass
            critical_events.sort(key=lambda e: e.get("first_seen",""))
            print(f"[{session_id}] Timeline: {len(critical_events)} events")
            for ev in critical_events[:3]:
                print(f"  {ev['severity']} {ev['label']} {ev['first_seen']}")
            report["event_timeline"] = critical_events
        except Exception:
            report["event_timeline"] = []

        SESSIONS[session_id]["status"]   = "complete"
        SESSIONS[session_id]["progress"] = 100
        SESSIONS[session_id]["message"]  = "RCA complete"
        SESSIONS[session_id]["report"]   = report
        print(f"[{session_id}] Complete")

    except Exception as e:
        SESSIONS[session_id]["status"]  = "error"
        SESSIONS[session_id]["error"]   = str(e)
        SESSIONS[session_id]["message"] = f"Error: {e}"
        print(f"[{session_id}] Error: {e}")


@app.get("/api/status/{session_id}")
async def get_status(session_id: str):
    if session_id not in SESSIONS:
        return JSONResponse(
            {"error": "Session not found"},
            status_code=404
        )
    s = SESSIONS[session_id]
    return {
        "session_id": session_id,
        "status":     s["status"],
        "progress":   s["progress"],
        "message":    s["message"],
        "error":      s["error"]
    }


@app.get("/api/report/{session_id}")
async def get_report(session_id: str):
    if session_id not in SESSIONS:
        return JSONResponse(
            {"error": "Session not found"},
            status_code=404
        )
    s = SESSIONS[session_id]
    if s["status"] != "complete":
        return JSONResponse(
            {"error": "Report not ready yet"},
            status_code=202
        )
    return s["report"]


@app.get("/api/context/{session_id}")
async def get_context(session_id: str):
    result = {"session_id": session_id}
    for name, filename in [
        ("triage_context",   f"{session_id}_triage.txt"),
        ("sigma_hits",       f"{session_id}_sigma_hits.json"),
        ("sigma_lite_hits",  f"{session_id}_sigma_lite.json"),
        ("event_groups",     f"{session_id}_templates.json"),
        ("scenario_hits",    f"{session_id}_scenario_hits.json"),
    ]:
        path = UPLOAD_DIR / filename
        try:
            with open(path) as f:
                if filename.endswith(".json"):
                    result[name] = json.load(f)
                else:
                    result[name] = f.read()
        except Exception:
            result[name] = None
    return result


@app.get("/api/logs/{session_id}")
async def get_parsed_logs(session_id: str):
    if session_id not in SESSIONS:
        return JSONResponse({"error": "Session not found"}, status_code=404)
    path = UPLOAD_DIR / f"{session_id}_events.json"
    if not path.exists():
        return JSONResponse({"error": "Parsed logs not available"}, status_code=404)
    return FileResponse(
        str(path),
        media_type="application/json",
        filename=f"CaseForge_{session_id}_parsed_logs.json",
    )


@app.get("/api/health")
async def health_check():
    import shutil
    disk = shutil.disk_usage("/")
    disk_free_gb = round(disk.free / (1024 ** 3), 1)

    gemini_key_count = 0
    if os.environ.get("GEMINI_API_KEY", ""):
        gemini_key_count += 1
    i = 2
    while os.environ.get(f"GEMINI_API_KEY_{i}", ""):
        gemini_key_count += 1
        i += 1

    return {
        "status":          "healthy",
        "version":         "1.0.0",
        "gemini_keys":     gemini_key_count,
        "xai_configured":  bool(os.environ.get("XAI_API_KEY", "")),
        "vt_configured":   bool(os.environ.get("VT_API_KEY", "")),
        "abuseipdb_configured": bool(
            os.environ.get("ABUSEIPDB_API_KEY", "")
        ),
        "disk_free_gb":    disk_free_gb,
        "active_sessions": len(SESSIONS),
        "upload_dir":      str(UPLOAD_DIR),
    }


EID_NAMES_SEARCH = {
    # Security channel
    "4624": "Successful Logon",              "4625": "Failed Logon",
    "4634": "Logoff",                        "4647": "User Initiated Logoff",
    "4648": "Logon with Explicit Credentials","4662": "DS Object Access",
    "4672": "Special Privileges Assigned",   "4673": "Privileged Service Called",
    "4674": "Privileged Object Operation",   "4688": "Process Creation",
    "4689": "Process Exit",                  "4697": "Service Installed",
    "4698": "Scheduled Task Created",        "4699": "Scheduled Task Deleted",
    "4700": "Scheduled Task Enabled",        "4701": "Scheduled Task Disabled",
    "4702": "Scheduled Task Updated",        "4719": "Audit Policy Changed",
    "4720": "User Account Created",          "4722": "User Account Enabled",
    "4724": "Password Reset Attempt",        "4725": "User Account Disabled",
    "4726": "User Account Deleted",          "4728": "Member Added to Security Group",
    "4732": "Member Added to Local Group",   "4756": "Member Added to Universal Group",
    "4740": "Account Locked Out",            "4767": "Account Unlocked",
    "4657": "Registry Value Modified",       "4663": "Object Access Attempted",
    "4768": "Kerberos TGT Request",          "4769": "Kerberos Service Ticket",
    "4771": "Kerberos Pre-Auth Failed",      "4776": "NTLM Authentication",
    "4778": "Session Reconnected",           "4779": "Session Disconnected",
    "5140": "Network Share Accessed",        "5145": "Network Share Object Check",
    "7036": "Service State Changed",         "7045": "New Service Installed",
    "1102": "Security Log Cleared",          "4104": "PowerShell Script Block",
    # TerminalServices / RDP  (EID 22 and 25 also used by Sysmon — resolved by channel at query time)
    "21":   "RDP Session Logon",
    "23":   "RDP Session Logoff",            "24":   "RDP Session Disconnected",
    "39":   "RDP Session Disconnect by User",
    "40":   "RDP Session Disconnect Reason", "41":   "RDP Session Reconnect Attempt",
    "1149": "RDP Auth Success (No Cred Prompt)",
    # TaskScheduler
    "100":  "Task Started",                  "101":  "Task Start Failed",
    "102":  "Task Completed",                "103":  "Action Failed",
    "106":  "Task Registered",               "107":  "Task Triggered",
    "108":  "Task Terminated",               "110":  "Task Triggered (User)",
    "129":  "Task Process Launched",         "140":  "Task Registration Updated",
    "141":  "Task Deleted",                  "200":  "Task Action Executed",
    "201":  "Task Action Completed",
    # WMI
    "5857": "WMI Provider Started",          "5858": "WMI Query Error",
    "5859": "WMI Filter Activity",           "5860": "WMI Temporary Subscription",
    "5861": "WMI Permanent Subscription",
    # SMB
    "551":  "SMB Session Auth Failure",      "1006": "SMB Access Denied",
    # PowerShell / WinRM
    "4105": "PS Script Start",               "4106": "PS Script Stop",
    "4103": "PS Module Log",                 "4100": "PS Error",
    "142":  "WinRM Connection Error",        "161":  "WinRM Auth Error",
    # Sysmon
    "1":    "Process Created (Sysmon)",      "2":    "File Creation Time Changed (Sysmon)",
    "3":    "Network Connection (Sysmon)",   "5":    "Process Terminated (Sysmon)",
    "6":    "Driver Loaded (Sysmon)",        "7":    "Image Loaded (Sysmon)",
    "8":    "Remote Thread Created (Sysmon)","10":   "Process Access (Sysmon)",
    "11":   "File Created (Sysmon)",         "12":   "Registry Created/Deleted (Sysmon)",
    "13":   "Registry Value Set (Sysmon)",   "15":   "File Stream Created (Sysmon)",
    "17":   "Named Pipe Created (Sysmon)",   "18":   "Named Pipe Connected (Sysmon)",
    "22":   "DNS Query (Sysmon)",            "25":   "Process Tampering (Sysmon)",  # fallback; resolved by channel at query time
    "26":   "File Delete Logged (Sysmon)",
    # System / Firewall
    "7031": "Service Crashed",               "7034": "Service Exited Unexpectedly",
    "7040": "Service Start Type Changed",    "16":   "Hive Loaded (Kernel)",
    "2008": "Firewall Settings Changed",
}

SEVERITY_MAP_SEARCH = {
    "4625": "high", "4648": "high", "4672": "medium", "4688": "medium",
    "4698": "high", "4699": "high", "4720": "high",   "4726": "high",
    "4728": "high", "4732": "high", "7045": "high",   "1102": "critical",
    "4104": "high", "1": "medium",  "3": "medium",    "10": "high",
    "25": "high",   "4776": "medium",
}


def _parse_chainsaw_jsonl_event(raw: dict) -> dict:
    """Normalise a single event from chainsaw --jsonl output."""
    event_obj  = raw.get("Event", {}) or {}
    system     = event_obj.get("System", {}) or {}
    event_data = event_obj.get("EventData", {}) or event_obj.get("UserData", {}) or {}

    # Flatten nested UserData — skip _attributes dicts, use the first real data dict
    # e.g. UserData = {"EventXML_attributes": {"xmlns":...}, "EventXML": {"User":..., "SessionID":...}}
    # We want EventXML, not EventXML_attributes
    if isinstance(event_data, dict):
        for k, v in event_data.items():
            if isinstance(v, dict) and not k.endswith("_attributes"):
                event_data = v
                break

    eid_raw = system.get("EventID", "")
    eid = str(eid_raw) if not isinstance(eid_raw, dict) else str(eid_raw.get("#text", ""))

    ts_raw = (system.get("TimeCreated_attributes") or {}).get("SystemTime", "")
    ts = re.sub(r"\.\d+", "", ts_raw)
    if ts and not ts.endswith("Z"):
        ts += "Z"

    channel_raw = system.get("Channel", "")
    channel = str(channel_raw) if not isinstance(channel_raw, dict) else str(channel_raw.get("#text", ""))
    computer = str(system.get("Computer", "") or "")

    def _flat(d, key):
        if not isinstance(d, dict):
            return ""
        v = d.get(key, "")
        if isinstance(v, list):
            v = " ".join(str(x) for x in v if x)
        return str(v).strip() if v is not None else ""

    def _val(v):
        """Normalise a raw value to a clean string — handles lists, #text dicts, etc."""
        if v is None:
            return ""
        if isinstance(v, list):
            return " ".join(str(x) for x in v if x is not None and str(x).strip())
        if isinstance(v, dict):
            return str(v.get("#text", "") or next(iter(v.values()), ""))
        return str(v).strip()

    # User — covers Security, TerminalServices (User), TaskScheduler (UserContext/UserName), RDP auth (Param1)
    user = (
        _flat(event_data, "SubjectUserName") or
        _flat(event_data, "TargetUserName")  or
        _flat(event_data, "User")            or
        _flat(event_data, "UserContext")     or
        _flat(event_data, "UserName")        or
        _flat(event_data, "AccountName")     or
        _flat(event_data, "Param1")
    )
    # Source IP — covers Security (IpAddress), RDP (Address), RDP auth (Param3), SMB (SourceAddress)
    src_ip = (
        _flat(event_data, "IpAddress")     or
        _flat(event_data, "Address")       or
        _flat(event_data, "SourceAddress") or
        _flat(event_data, "Param3")
    )
    # Destination / workstation — RDP auth has Param2 = workstation/source computer
    workstation = _flat(event_data, "WorkstationName") or _flat(event_data, "Param2")

    process = _flat(event_data, "NewProcessName") or _flat(event_data, "Image") or \
              _flat(event_data, "ProcessName")
    cmdline = _flat(event_data, "CommandLine") or _flat(event_data, "ProcessCommandLine")
    parent  = _flat(event_data, "ParentProcessName") or _flat(event_data, "ParentImage")

    process_name = process.split("\\")[-1] if process else ""
    parent_name  = parent.split("\\")[-1]  if parent  else ""

    # Build details dict — keep ALL EventData fields, skip only true XML noise
    _xml_noise = {"#text", "Data"}
    details = {}
    for k, v in event_data.items():
        if k in _xml_noise or k.endswith("_attributes"):
            continue
        clean = _val(v)
        if clean and clean not in ("null", "None"):
            details[k] = clean

    # Add System-level metadata fields that are useful for forensic review
    _exec = system.get("Execution_attributes") or system.get("Execution") or {}
    if isinstance(_exec, dict):
        if _exec.get("ProcessID") or _exec.get("@ProcessID"):
            details["_ProcessID"]  = str(_exec.get("ProcessID") or _exec.get("@ProcessID",""))
        if _exec.get("ThreadID") or _exec.get("@ThreadID"):
            details["_ThreadID"]   = str(_exec.get("ThreadID") or _exec.get("@ThreadID",""))
    _prov = system.get("Provider_attributes") or system.get("Provider") or {}
    if isinstance(_prov, dict):
        prov_name = _prov.get("Name") or _prov.get("@Name","")
        if prov_name:
            details["_Provider"] = str(prov_name)
    rec_id = system.get("EventRecordID","")
    if rec_id:
        details["_RecordID"] = str(rec_id)
    level = system.get("Level","")
    if level:
        _level_names = {"0":"Information","1":"Critical","2":"Error","3":"Warning","4":"Information","5":"Verbose"}
        details["_Level"] = _level_names.get(str(level), str(level))
    keywords = system.get("Keywords","")
    if keywords:
        details["_Keywords"] = str(keywords)

    severity = SEVERITY_MAP_SEARCH.get(eid, "info")

    # Channel-aware event name: resolve ambiguous EIDs by channel, then fall back to map
    _ch = channel.lower()
    if eid == "22":
        _event_name = "DNS Query (Sysmon)" if "sysmon" in _ch else "RDP Shell Start"
    elif eid == "25":
        _event_name = "Process Tampering (Sysmon)" if "sysmon" in _ch else "RDP Session Reconnected"
    else:
        _event_name = EID_NAMES_SEARCH.get(eid, f"Event {eid}" if eid else "Unknown Event")

    return {
        "ts":             ts or "unknown",
        "event_id":       eid,
        "event_name":     _event_name,
        "computer":       computer,
        "channel":        channel,
        "severity":       severity,
        "user":           user,
        "src_ip":         src_ip,
        "workstation":    workstation,
        "process":        process_name,
        "full_process":   process,
        "cmdline":        cmdline,
        "parent_process": parent_name,
        "details":        details,
        "raw":            raw,
        "source":         "evtx",
    }


class SearchQuery(BaseModel):
    query:       str
    search_type: str = "auto"


# Sysmon EIDs — only valid when channel contains "sysmon".
# EIDs 21-25 are reused by Terminal Services with different meanings:
#   21 → RDP session logon,  22 → shell start,  23 → session logoff,
#   24 → disconnect,         25 → reconnect  (all info-level, not attacks).
_SYSMON_EIDS = {
    "1","2","3","4","5","6","7","8","9","10","11","12","13","14",
    "15","16","17","18","19","20","21","22","23","24","25","26","29",
}

# EIDs that live exclusively on the Security channel.
# Used to filter out false positives when other EVTX files happen to have
# the same numerical EventID from a different provider.
_SECURITY_ONLY_EIDS = {
    "1100","1102","1104",
    "4608","4611","4612","4614","4615","4616","4618","4621",
    "4624","4625","4626","4627","4634","4647","4648","4649",
    "4650","4651","4656","4657","4658","4659","4660","4662",
    "4663","4670","4672","4673","4674","4688","4689","4697",
    "4698","4699","4700","4701","4702","4717","4718","4719",
    "4720","4721","4722","4723","4724","4725","4726","4728",
    "4729","4732","4733","4735","4737","4738","4740","4741",
    "4743","4756","4757","4767","4768","4769","4770","4771",
    "4776","4778","4779","4798","4799","5136","5137","5138",
    "5139","5140","5141","5142","5143","5144","5145","5168",
}


# Channel keyword → EID set for every non-Security, non-Sysmon provider.
_CHANNEL_EID_GUARDS: list[tuple[str, set]] = [
    ("powershell", {"4100","4103","4104","4105","4106","40961","40962"}),
    ("defender",   {"1116","1117","1118","1119","1120","5001","5004","5007","5010","5012"}),
    ("taskscheduler", {"106","140","141","200","201"}),
    ("wmi",        {"5857","5858","5859","5860","5861"}),
    ("firewall",   {"2004","2005","2006","2009","2033"}),
]

# Required fields for key Security EIDs — at least one must be present for the
# event to be treated as genuine. Prevents non-Security providers that reuse the
# same numeric EID (e.g. EventSystem using 4625 for duplicate-suppression) from
# producing false positives.
_EID_REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "4625": ("TargetUserName", "LogonType", "SubStatus", "Status"),
    "4624": ("TargetUserName", "LogonType"),
    "4648": ("TargetUserName", "TargetServerName"),
    "4720": ("TargetUserName", "SamAccountName"),
    "4740": ("TargetUserName", "TargetDomainName"),
    "4688": ("NewProcessName", "SubjectUserName"),
    "4698": ("TaskName", "SubjectUserName"),
    "4672": ("SubjectUserName", "PrivilegeList"),
    "4771": ("TargetUserName", "Status"),
    "4776": ("TargetUserName",),
}


def _fields_ok(eid: str, event_fields: dict) -> bool:
    """Return False if the event lacks the fields expected for this EID.

    Only applied to EIDs in _EID_REQUIRED_FIELDS. For those, at least one
    required field must be present and non-empty. Events with none of the
    expected fields are almost certainly from the wrong provider.
    """
    required = _EID_REQUIRED_FIELDS.get(eid)
    if not required:
        return True
    return any(event_fields.get(f) for f in required)


def _channel_ok(eid: str, channel: str) -> bool:
    """Return False if the event's EID doesn't match its channel.

    Guards (all allow empty channel — synthetic/test EVTX omit it):
    - Security EIDs must come from the Security channel.
    - Sysmon EIDs (1-29) must come from a Sysmon channel.
    - PowerShell / Defender / TaskScheduler / WMI / Firewall EIDs must come
      from their respective channels.
    """
    ch = (channel or "").lower()
    if not ch:
        return True
    if eid in _SECURITY_ONLY_EIDS:
        return "security" in ch
    if eid in _SYSMON_EIDS:
        return "sysmon" in ch
    for chan_kw, eid_set in _CHANNEL_EID_GUARDS:
        if eid in eid_set:
            return chan_kw in ch
    return True


@app.post("/api/search/{session_id}")
async def search_logs(session_id: str, body: SearchQuery):
    if session_id not in SESSIONS:
        return JSONResponse({"error": "Session not found"}, status_code=404)

    s = SESSIONS[session_id]
    if s["status"] != "complete":
        return JSONResponse({"error": "Analysis not complete yet"}, status_code=202)

    query = body.query.strip()
    if not query or len(query) < 2:
        return JSONResponse({"error": "Query must be at least 2 characters"}, status_code=400)
    if len(query) > 256:
        return JSONResponse({"error": "Query too long"}, status_code=400)

    # Detect search intent
    import re as _re
    _is_exe_search = bool(_re.search(r'\.(exe|dll|bat|ps1|vbs|cmd|scr|msi|jar)$', query, _re.I))
    _is_ip_search  = bool(_re.match(r'^\d{1,3}(\.\d{1,3}){1,3}$', query))
    # EID search: "4624", "EID 4624", "EID4624", "eid:4624"
    _eid_match     = _re.match(r'^(?:eid\s*:?\s*)?(\d{1,5})$', query.strip(), _re.I)
    _eid_number    = _eid_match.group(1) if _eid_match else None

    # Locate ALL uploaded EVTX files for this session
    evtx_files = sorted(UPLOAD_DIR.glob(f"{session_id}_upload_*.evtx"))

    # If DOMAIN\username pattern, also search the bare username part
    bare_query = query
    domain_prefix = None
    if "\\" in query:
        parts = query.split("\\", 1)
        domain_prefix = parts[0]
        bare_query = parts[1]

    # Process fields checked for exe/process searches
    _PROCESS_FIELDS = {
        "NewProcessName", "Image", "ProcessName", "CommandLine",
        "ProcessCommandLine", "ParentProcessName", "ParentImage",
        "TargetFilename", "ImageLoaded", "ServiceFileName",
    }

    # EIDs that can legitimately contain exe/process paths — used to block
    # false positives from DCOM, BITS, COM+ etc. hitting raw binary matches
    _PROCESS_EIDS = {
        "1", "5", "7", "11", "13", "14", "23", "25",      # Sysmon
        "4688", "4689",                                     # Security: process create/exit
        "4698", "4702",                                     # Security: scheduled task
        "7045", "7040",                                     # System: service install/change
        "4663", "4656",                                     # Security: object access (LSASS)
    }

    # Escape regex metacharacters so Chainsaw treats query as a literal string
    chainsaw_pattern = _re.escape(query)

    results  = []
    chainsaw = "./chainsaw/chainsaw"

    # ── 0. EID search — use Chainsaw --tau for exact EventID match ───────
    if _eid_number and evtx_files and os.path.isfile(chainsaw):
        for evtx_path in evtx_files:
            try:
                cmd = [chainsaw, "search", str(evtx_path),
                       "--tau", f"Event.System.EventID: ={_eid_number}",
                       "--jsonl", "--skip-errors"]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                for line in proc.stdout.splitlines():
                    line = line.strip()
                    if not line or not line.startswith("{"):
                        continue
                    try:
                        parsed = _parse_chainsaw_jsonl_event(json.loads(line))
                        if not _channel_ok(parsed.get("event_id",""), parsed.get("channel","")):
                            continue
                        if not _fields_ok(parsed.get("event_id",""), parsed.get("details",{})):
                            continue
                        results.append(parsed)
                    except Exception:
                        pass
            except subprocess.TimeoutExpired:
                print(f"[search] eid chainsaw timeout: {evtx_path}")
            except Exception as ex:
                print(f"[search] eid chainsaw error: {ex}")
        # Python fallback for EID if Chainsaw gave nothing
        if not results and evtx_files:
            from pipeline.evtx_parser import parse_evtx
            count = 0
            for evtx_path in evtx_files:
                if count >= 500:
                    break
                try:
                    for event in parse_evtx(str(evtx_path)):
                        if count >= 500:
                            break
                        meta    = event.get("metadata", {})
                        channel = meta.get("Channel", "")
                        edata   = meta.get("EventData", {}) or {}
                        if str(meta.get("EventID","")) != _eid_number:
                            continue
                        # Validate channel — prevents non-Security logs matching Security EIDs
                        if not _channel_ok(_eid_number, channel):
                            continue
                        # Validate fields — ensures the event has data consistent
                        # with the EID (e.g. a real 4625 must have TargetUserName or LogonType)
                        if not _fields_ok(_eid_number, edata):
                            continue
                        _ch_lwr = channel.lower()
                        if _eid_number == "22":
                            _ename = "DNS Query (Sysmon)" if "sysmon" in _ch_lwr else "RDP Shell Start"
                        elif _eid_number == "25":
                            _ename = "Process Tampering (Sysmon)" if "sysmon" in _ch_lwr else "RDP Session Reconnected"
                        else:
                            _ename = EID_NAMES_SEARCH.get(_eid_number, f"Event {_eid_number}")
                        sd = edata.get("SubjectDomainName","") or ""
                        su = edata.get("SubjectUserName","")   or ""
                        td = edata.get("TargetDomainName","")  or ""
                        tu = edata.get("TargetUserName","")    or ""
                        disp_user = (
                            (f"{sd}\\{su}" if sd and su else su) or
                            (f"{td}\\{tu}" if td and tu else tu) or
                            edata.get("User","") or edata.get("UserContext","") or
                            edata.get("UserName","") or edata.get("Param1","") or ""
                        )
                        # Use the full raw event JSON so the frontend shows complete data
                        try:
                            raw_obj = json.loads(event["raw"]) if isinstance(event.get("raw"), str) else meta
                        except Exception:
                            raw_obj = meta
                        results.append({
                            "ts":          event.get("ts","unknown"),
                            "event_id":    _eid_number,
                            "event_name":  _ename,
                            "computer":    meta.get("Computer",""),
                            "channel":     channel,
                            "severity":    event.get("severity","info"),
                            "user":        disp_user,
                            "src_ip":      edata.get("IpAddress","") or edata.get("Address","") or edata.get("Param3","") or "",
                            "workstation": edata.get("WorkstationName","") or edata.get("Param2","") or "",
                            "process":     (edata.get("NewProcessName") or edata.get("Image") or "").split("\\")[-1],
                            "full_process":edata.get("NewProcessName") or edata.get("Image") or "",
                            "cmdline":     edata.get("CommandLine") or edata.get("ProcessCommandLine") or "",
                            "parent_process":(edata.get("ParentProcessName") or edata.get("ParentImage") or "").split("\\")[-1],
                            "details":     {k:str(v) for k,v in edata.items() if v},
                            "raw":         raw_obj,
                            "source":      "evtx",
                        })
                        count += 1
                except Exception as ex:
                    print(f"[search] eid py error: {ex}")
        # Return early — don't run general text search for EID queries
        results.sort(key=lambda e: e.get("ts") or "9999")
        seen = set(); deduped = []
        for r in results:
            key = f"{r['ts']}|{r['event_id']}|{r['computer']}"
            if key not in seen:
                seen.add(key); deduped.append(r)
        return {"query": query, "search_type": "eid", "total": len(deduped), "timeline": deduped[:300]}

    # ── 1. Chainsaw JSONL search across ALL evtx files ──────────────────
    if evtx_files and os.path.isfile(chainsaw):
        for evtx_path in evtx_files:
            try:
                cmd = [chainsaw, "search", chainsaw_pattern, str(evtx_path),
                       "-i", "--jsonl", "--skip-errors"]
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=60
                )
                for line in proc.stdout.splitlines():
                    line = line.strip()
                    if not line or not line.startswith("{"):
                        continue
                    try:
                        raw = json.loads(line)
                        parsed = _parse_chainsaw_jsonl_event(raw)
                        # For exe searches, only keep events where query appears in process fields
                        if _is_exe_search:
                            q_low = query.lower()
                            proc_text = " ".join([
                                parsed.get("process",""), parsed.get("full_process",""),
                                parsed.get("parent_process",""), parsed.get("cmdline",""),
                                *[str(parsed.get("details",{}).get(f,"")) for f in _PROCESS_FIELDS]
                            ]).lower()
                            # Skip if query not in process fields, OR event is from a
                            # non-process EID (DCOM/COM+/BITS etc. can match via raw binary)
                            eid_ok = (not parsed.get("event_id")) or (parsed.get("event_id") in _PROCESS_EIDS)
                            if q_low not in proc_text or not eid_ok:
                                continue
                        results.append(parsed)
                    except Exception:
                        pass
                # If DOMAIN\user gave 0 results, also search bare username
                if not results and bare_query != query:
                    cmd2 = [chainsaw, "search", _re.escape(bare_query), str(evtx_path),
                            "-i", "--jsonl", "--skip-errors"]
                    proc2 = subprocess.run(
                        cmd2, capture_output=True, text=True, timeout=60
                    )
                    for line in proc2.stdout.splitlines():
                        line = line.strip()
                        if not line or not line.startswith("{"):
                            continue
                        try:
                            raw = json.loads(line)
                            results.append(_parse_chainsaw_jsonl_event(raw))
                        except Exception:
                            pass
            except subprocess.TimeoutExpired:
                print(f"[search] chainsaw timeout: {evtx_path}")
            except Exception as e:
                print(f"[search] chainsaw error: {e}")

    # ── 2. Python EVTX fallback (always runs — catches what Chainsaw misses) ──
    if not results and evtx_files:
        from pipeline.evtx_parser import parse_evtx
        # Build list of terms to match: full query + bare username if DOMAIN\user
        q_terms = list({query.lower(), bare_query.lower()})
        count   = 0
        for evtx_path in evtx_files:
            if count >= 500:
                break
            try:
                for event in parse_evtx(str(evtx_path)):
                    if count >= 500:
                        break
                    meta   = event.get("metadata", {})
                    edata  = meta.get("EventData", {}) or {}

                    # Build searchable text
                    subject_domain = edata.get("SubjectDomainName", "") or ""
                    subject_user   = edata.get("SubjectUserName", "") or ""
                    target_domain  = edata.get("TargetDomainName", "") or ""
                    target_user    = edata.get("TargetUserName", "") or ""
                    combined_users = []
                    if subject_domain and subject_user:
                        combined_users.append(f"{subject_domain}\\{subject_user}".lower())
                    if target_domain and target_user:
                        combined_users.append(f"{target_domain}\\{target_user}".lower())

                    eid = meta.get("EventID", "")

                    if _is_exe_search:
                        # Skip non-process EIDs (DCOM/COM+/BITS etc.)
                        if str(eid) and str(eid) not in _PROCESS_EIDS:
                            continue
                        # Only match against process-related field values
                        proc_vals = " ".join(
                            str(edata.get(f, "")).lower() for f in _PROCESS_FIELDS
                        )
                        searchable = proc_vals
                    else:
                        field_values = " ".join(str(v).lower() for v in edata.values() if v)
                        searchable   = field_values + " " + " ".join(combined_users)

                    if not any(t in searchable for t in q_terms):
                        continue
                    _skip_py = {"SubjectUserSid", "SubjectDomainName", "SubjectLogonId",
                                "TargetDomainName", "TargetLogonId", "TransmittedServices", "Binary"}

                    # Build display user — prefer DOMAIN\user format when domain present
                    disp_user = ""
                    if subject_domain and subject_user:
                        disp_user = f"{subject_domain}\\{subject_user}"
                    elif target_domain and target_user:
                        disp_user = f"{target_domain}\\{target_user}"
                    else:
                        disp_user = (
                            subject_user or target_user or
                            edata.get("User","") or edata.get("UserContext","") or
                            edata.get("UserName","") or edata.get("Param1","") or ""
                        )

                    disp_src_ip = (
                        edata.get("IpAddress","")     or edata.get("Address","") or
                        edata.get("SourceAddress","") or edata.get("Param3","") or ""
                    )
                    disp_workstation = edata.get("WorkstationName","") or edata.get("Param2","") or ""

                    _ch2 = meta.get("Channel", "").lower()
                    if eid == "22":
                        _ename2 = "DNS Query (Sysmon)" if "sysmon" in _ch2 else "RDP Shell Start"
                    elif eid == "25":
                        _ename2 = "Process Tampering (Sysmon)" if "sysmon" in _ch2 else "RDP Session Reconnected"
                    else:
                        _ename2 = EID_NAMES_SEARCH.get(eid, f"Event {eid}")
                    try:
                        raw_obj2 = json.loads(event["raw"]) if isinstance(event.get("raw"), str) else meta
                    except Exception:
                        raw_obj2 = meta
                    results.append({
                        "ts":             event.get("ts", "unknown"),
                        "event_id":       eid,
                        "event_name":     _ename2,
                        "computer":       meta.get("Computer", ""),
                        "channel":        meta.get("Channel", ""),
                        "severity":       event.get("severity", "info"),
                        "user":           disp_user,
                        "src_ip":         disp_src_ip,
                        "workstation":    disp_workstation,
                        "process":        (edata.get("NewProcessName") or edata.get("Image") or edata.get("ProcessName") or "").split("\\")[-1],
                        "full_process":   edata.get("NewProcessName") or edata.get("Image") or edata.get("ProcessName") or "",
                        "cmdline":        edata.get("CommandLine") or edata.get("ProcessCommandLine") or "",
                        "parent_process": (edata.get("ParentProcessName") or edata.get("ParentImage") or "").split("\\")[-1],
                        "details":        {k: str(v) for k, v in edata.items() if v and k not in _skip_py},
                        "raw":            raw_obj2,
                        "source":         "evtx",
                    })
                    count += 1
            except Exception as e:
                print(f"[search] python parse error: {e}")

    # ── 3. Fallback: search stored sigma hits JSON ───────────────────────
    if not results:
        q_lower = query.lower()
        for fname in [f"{session_id}_sigma_hits.json", f"{session_id}_sigma_lite.json"]:
            fpath = UPLOAD_DIR / fname
            try:
                with open(fpath) as f:
                    hits = json.load(f)
                for hit in hits:
                    if q_lower in json.dumps(hit).lower():
                        results.append({
                            "ts":             hit.get("first_seen", "unknown"),
                            "event_id":       "",
                            "event_name":     hit.get("rule_name", "Detection Match"),
                            "computer":       (hit.get("systems") or [""])[0],
                            "channel":        hit.get("channel", ""),
                            "severity":       hit.get("severity", "medium"),
                            "user":           "",
                            "src_ip":         "",
                            "process":        "",
                            "full_process":   "",
                            "cmdline":        "",
                            "parent_process": "",
                            "details":        {"context": (hit.get("sample_raw") or "")[:300]},
                            "source":         "detection",
                        })
            except Exception:
                pass

    # ── Sort by timestamp, deduplicate ──────────────────────────────────
    results.sort(key=lambda e: e.get("ts") or "9999")

    seen    = set()
    deduped = []
    for r in results:
        key = f"{r['ts']}|{r['event_id']}|{r['computer']}"
        if key not in seen:
            seen.add(key)
            deduped.append(r)

    return {
        "query":       query,
        "search_type": body.search_type,
        "total":       len(deduped),
        "timeline":    deduped[:300],
    }


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=port,
        reload=True
    )
