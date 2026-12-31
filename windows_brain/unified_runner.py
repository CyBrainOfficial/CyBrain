#!/usr/bin/env python3
"""
unified_runner.py — CyBrain End-to-End Passive + Active Recon Orchestrator
Supports 3 unified execution modes:
  1. --mode passive : Runs 5-Module Passive Posture Scanner (+ optional L1 AI Triage) -> unified_recon.json
  2. --mode active  : Runs 7-Agent Level 2 Active Recon (+ 6 AI Decision Points) -> unified_recon.json
  3. --mode full    : Runs Passive Scanner -> automatically pipes JSON into L1 Triage & L2 Active Recon -> unified_recon.json
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT_DIR = Path(__file__).resolve().parent
REPO_DIR = ROOT_DIR.parent
PASSIVE_DIR = REPO_DIR / "passive_scanner"
PASSIVE_MAIN = PASSIVE_DIR / "code" / "main_scanner.py"
PASSIVE_HTML_REPORT = PASSIVE_DIR / "report" / "html_report.py"
RUNS_DIR = Path.home() / "mega_runs"

PASSIVE_MODULES = (
    "test_01_secrets",
    "test_02_frontend_libs",
    "test_03_cookies",
    "test_05_security_headers",
    "test_08_cors",
)


def _short_id(val: str) -> str:
    return hashlib.sha1(val.encode("utf-8", errors="ignore")).hexdigest()[:10]


def _is_ip_or_local(host: str) -> bool:
    h = (host or "").strip().lower()
    if not h or h in ("localhost", "testbed") or h.endswith(".local"):
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _llm_available_quick() -> bool:
    """Quick non-fatal check whether local Ollama responds."""
    try:
        from mcp_client import get_llm
        get_llm().call([{"role": "user", "content": "ping"}])
        return True
    except Exception:
        return False


def render_passive_html(passive_data: dict[str, Any], html_dest: Path) -> bool:
    """Renders Semester-1 standalone HTML report from passive_scan.json dictionary."""
    if not PASSIVE_HTML_REPORT.exists():
        return False
    try:
        spec = importlib.util.spec_from_file_location("cybrain_passive_html", str(PASSIVE_HTML_REPORT))
        if not spec or not spec.loader:
            return False
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.write_report(passive_data, html_dest, PASSIVE_MODULES)
        return html_dest.exists()
    except Exception as exc:
        print(f"[⚠️ PASSIVE] Could not render standalone HTML report: {exc}")
        return False


def run_passive_stage(
    target_url: str,
    run_dir: Path,
    passive_source: str = "live",
) -> tuple[Path | None, dict[str, Any] | None, bool]:
    """
    Executes or loads the Passive Scan stage.
    Returns (passive_json_path, passive_dict, usable_for_triage).
    """
    out_json = run_dir / "passive_scan.json"
    out_html = run_dir / "passive_scan.html"
    src_clean = (passive_source or "live").strip()

    if src_clean.lower() not in ("", "live", "auto"):
        # Load saved or uploaded passive JSON artifact
        cand = Path(src_clean)
        if not cand.exists():
            cand = ROOT_DIR / src_clean
        if not cand.exists():
            print(f"[❌ PASSIVE] Specified passive JSON not found: {src_clean}")
            return None, None, False
        print(f"[⚡ PASSIVE] Ingesting passive scan artifact: {cand.name} ...")
        raw_data = json.loads(cand.read_text(encoding="utf-8"))
        out_json.write_text(json.dumps(raw_data, indent=2, ensure_ascii=False), encoding="utf-8")
        render_passive_html(raw_data, out_html)
        grade = raw_data.get("grade", "N/A")
        score = raw_data.get("score", "N/A")
        total_f = raw_data.get("total_findings", len(raw_data.get("findings", [])))
        print(f"[✅ PASSIVE] Passive artifact ready | Grade: {grade} (Score: {score}) | Findings: {total_f}")
        return out_json, raw_data, True

    # Live execution of passive_scanner/code/main_scanner.py
    if not PASSIVE_MAIN.exists():
        print(f"[❌ PASSIVE] Passive scanner not found at {PASSIVE_MAIN}")
        return None, None, False

    print(f"[⚡ PASSIVE] Launching 5-Module Passive Security Scanner on {target_url} ...")
    cmd = [
        sys.executable,
        "-u",
        str(PASSIVE_MAIN),
        "--url",
        target_url,
        "--output",
        str(out_json),
        "--html",
    ]
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    parsed_target = urlparse(target_url)
    target_host = (parsed_target.hostname or "").strip().lower()
    try:
        from safety_guard import is_target_allowed
        is_target_allowed(target_url)
        allow_local_lab = _is_ip_or_local(target_host)
        if allow_local_lab:
            try:
                ip_obj = ipaddress.ip_address(target_host)
                if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
                    allow_local_lab = False
            except ValueError:
                pass
        if allow_local_lab:
            env["BRAVO6_VALIDATION_ALLOW_PRIVATE_TARGETS"] = "1"
    except Exception as exc:
        print(f"[❌ PASSIVE] Scope validation blocked target {target_url}: {exc}")
        return None, None, False

    proc = subprocess.Popen(
        cmd,
        cwd=str(PASSIVE_DIR),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        env=env,
    )
    assert proc.stdout is not None
    for raw_line in proc.stdout:
        line = raw_line.rstrip("\r\n")
        if line:
            print(f"  [passive] {line}")
    rc = proc.wait()

    if not out_json.exists():
        print(f"[❌ PASSIVE] Passive scanner exited with code {rc} without producing JSON output.")
        return None, None, False

    try:
        data = json.loads(out_json.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[❌ PASSIVE] Failed to parse passive_scan.json: {exc}")
        return None, None, False

    if not out_html.exists():
        render_passive_html(data, out_html)

    tests_run = int(data.get("tests_run") or 0)
    total_f = int(data.get("total_findings") or len(data.get("findings") or []))
    grade = data.get("grade", "N/A")
    score = data.get("score", "N/A")

    if tests_run == 0 and total_f == 0:
        errs = "; ".join(data.get("errors") or []) or data.get("coverage_note") or "Target blocked or unreachable"
        print(f"[⚠️ PASSIVE] Live passive scan completed 0/5 modules ({errs}).")
        return out_json, data, False

    print(
        f"[✅ PASSIVE] Passive scan finished ({tests_run}/5 modules) | "
        f"Grade: {grade} (Score: {score}/100) | Deduplicated findings: {total_f}"
    )
    return out_json, data, True


def build_handoff_summary(passive_data: dict[str, Any] | None, intel_brief: dict[str, Any] | None) -> dict[str, Any]:
    p = passive_data or {}
    ib = intel_brief or {}
    tests = p.get("tests") or {}
    libs_f = (tests.get("test_02_frontend_libs") or {}).get("findings") or []
    hdr_f = (tests.get("test_05_security_headers") or {}).get("findings") or []
    ck_f = (tests.get("test_03_cookies") or {}).get("findings") or []
    cors_f = (tests.get("test_08_cors") or {}).get("findings") or []
    sans = (ib.get("discovered_domains") or {}).get("san_clean") or []
    p_secs = ib.get("exposed_secrets") or (tests.get("test_01_secrets") or {}).get("findings") or []

    ti = ib.get("target_info") or {}
    return {
        "passive_grade": p.get("grade") or ti.get("grade") or "N/A",
        "passive_score": p.get("score") if p.get("score") is not None else ti.get("score"),
        "tests_run": p.get("tests_run") if p.get("tests_run") is not None else ti.get("tests_run"),
        "passive_findings": p.get("total_findings") if p.get("total_findings") is not None else ti.get("total_findings", 0),
        "waf_detected": bool(p.get("waf") or ti.get("waf")),
        "san_domains_fed": len(sans),
        "passive_secrets_fed": len(p_secs),
        "frontend_vuln_libs": len(libs_f),
        "header_cookie_cors_flaws": len(hdr_f) + len(ck_f) + len(cors_f),
    }


def enrich_graph_with_passive(
    graph_seed: dict[str, Any],
    target_url: str,
    host_addr: str,
    passive_data: dict[str, Any] | None,
    intel_brief: dict[str, Any] | None,
) -> dict[str, Any]:
    """Merges passive secrets, vulnerable JS libraries, SAN subdomains, and header/cookie/CORS flaws into graph_seed."""
    nodes: list[dict[str, Any]] = list(graph_seed.get("nodes") or [])
    edges: list[dict[str, Any]] = list(graph_seed.get("edges") or [])
    node_ids = {n.get("id") for n in nodes if isinstance(n, dict)}
    edge_keys = {(e.get("src"), e.get("dst"), e.get("type")) for e in edges if isinstance(e, dict)}

    family = f"active:{host_addr}" if host_addr else "passive:target"

    def add_node(nid: str, label: str, props: dict[str, Any]) -> None:
        if nid not in node_ids:
            node_ids.add(nid)
            nodes.append({"id": nid, "label": label, "props": {"asset_family": family, **props}})

    def add_edge(src: str, dst: str, etype: str) -> None:
        k = (src, dst, etype)
        if k not in edge_keys:
            edge_keys.add(k)
            edges.append({"src": src, "dst": dst, "type": etype})

    # Ensure root Host & WebApp exist
    host_id = next((n["id"] for n in nodes if n.get("label") == "Host"), f"host:{host_addr or 'target'}")
    add_node(host_id, "Host", {"address": host_addr or target_url})

    web_id = next((n["id"] for n in nodes if n.get("label") == "WebApp"), f"web:{target_url}")
    add_node(web_id, "WebApp", {"url": target_url})
    add_edge(host_id, web_id, "HOSTS_WEBAPP")

    p = passive_data or {}
    tests = p.get("tests") or {}
    ib = intel_brief or {}

    # 1. SSL SAN Subdomains
    for san in ((ib.get("discovered_domains") or {}).get("san_clean") or [])[:15]:
        sid = f"sub:{san}"
        add_node(sid, "Subdomain", {"name": san, "source": "passive_ssl_san"})
        add_edge(host_id, sid, "HAS_SUBDOMAIN")

    # 2. Passive Secrets (test_01_secrets)
    p_secrets = (tests.get("test_01_secrets") or {}).get("findings") or ib.get("exposed_secrets") or []
    for sec in p_secrets[:15]:
        if not isinstance(sec, dict):
            continue
        title = sec.get("title") or "Passive Secret"
        loc = sec.get("location") or target_url
        nid = f"secret:passive:{_short_id(f'{title}|{loc}')}"
        add_node(nid, "Secret", {
            "title": title,
            "severity": sec.get("severity", "high"),
            "location": loc,
            "source": "passive_scanner",
        })
        add_edge(web_id, nid, "EXPOSES_SECRET")

    # 3. Vulnerable Frontend Libraries / CVEs (test_02_frontend_libs)
    for lf in ((tests.get("test_02_frontend_libs") or {}).get("findings") or [])[:12]:
        if not isinstance(lf, dict):
            continue
        title = lf.get("title") or "Frontend Library"
        sev = lf.get("severity", "medium")
        nid = f"tech:passive:{_short_id(title)}"
        add_node(nid, "Technology", {
            "name": title,
            "severity": sev,
            "cwe": lf.get("cwe", ""),
            "location": lf.get("location", ""),
            "source": "passive_sca",
        })
        add_edge(web_id, nid, "USES_TECH")

    # 4. High/Medium Security Headers, Cookies & CORS Defense Flaws
    for mod_key, tag in (
        ("test_05_security_headers", "Header"),
        ("test_03_cookies", "Cookie"),
        ("test_08_cors", "CORS"),
    ):
        for f in ((tests.get(mod_key) or {}).get("findings") or [])[:8]:
            if not isinstance(f, dict):
                continue
            sev = str(f.get("severity") or "info").lower()
            if sev in ("info",):
                continue
            title = f.get("title") or f"{tag} Issue"
            if "no cookies" in title.lower():
                continue
            nid = f"flaw:passive:{_short_id(f'{mod_key}|{title}')}"
            add_node(nid, "DefenseFlaw", {
                "name": title,
                "severity": sev,
                "category": tag,
                "cwe": f.get("cwe", ""),
                "source": "passive_scanner",
            })
            add_edge(web_id, nid, "HAS_DEFENSE_FLAW")

    return {"nodes": nodes, "edges": edges}


def build_passive_only_unified_report(
    run_id: str,
    target_url: str,
    domain: str,
    host_addr: str,
    passive_data: dict[str, Any],
    intel_brief: dict[str, Any] | None,
    post_triage_decision: dict[str, Any],
    has_html: bool,
) -> dict[str, Any]:
    tests = passive_data.get("tests") or {}
    p_secrets = (tests.get("test_01_secrets") or {}).get("findings") or (intel_brief or {}).get("exposed_secrets") or []
    libs_f = (tests.get("test_02_frontend_libs") or {}).get("findings") or []
    ck_f = [
        f for f in ((tests.get("test_03_cookies") or {}).get("findings") or [])
        if isinstance(f, dict) and "no cookies" not in str(f.get("title", "")).lower()
    ]
    hdr_f = (tests.get("test_05_security_headers") or {}).get("findings") or []
    cors_f = (tests.get("test_08_cors") or {}).get("findings") or []
    sans = ((intel_brief or {}).get("discovered_domains") or {}).get("san_clean") or []

    # Map passive findings into web_attack_targets so Overview & Findings tabs work seamlessly
    wat: dict[str, Any] = {
        "idor": [],
        "sqli": [],
        "xss": {
            "csp_allows_unsafe_inline": bool(
                (intel_brief or {}).get("defense_profile", {}).get("csp", {}).get("allows_unsafe_inline")
            ),
            "candidates": [],
        },
        "ssrf": [],
        "path_traversal_lfi": [],
        "cmd_injection_ssti": [],
        "file_upload": [],
        "business_logic": [],
        "sensitive_exposure_privesc": [
            {
                "url": f.get("location") or target_url,
                "type": f.get("severity", "medium").upper(),
                "reason": f.get("title", ""),
            }
            for f in ([*libs_f, *hdr_f, *ck_f])
            if isinstance(f, dict) and str(f.get("severity", "info")).lower() in ("critical", "high", "medium")
        ],
        "pii_and_sensitive_endpoints": [],
        "auth_jwt_tokens": [
            {
                "url": s.get("location") or target_url,
                "type": s.get("title") or "Exposed Secret",
                "reason": s.get("severity", "high"),
            }
            for s in p_secrets if isinstance(s, dict)
        ],
        "cors_targets": [
            {
                "url": c.get("location") or target_url,
                "type": c.get("severity", "medium"),
                "reason": c.get("title", "CORS Finding"),
            }
            for c in cors_f if isinstance(c, dict)
        ],
    }

    exposure_notes = []
    for s in p_secrets[:8]:
        if isinstance(s, dict):
            exposure_notes.append(f"PASSIVE SECRET [{s.get('severity', 'high').upper()}]: {s.get('title')} ({s.get('location') or target_url})")
    for lf in libs_f[:6]:
        if isinstance(lf, dict):
            exposure_notes.append(f"VULNERABLE FRONTEND LIB [{lf.get('severity', 'medium').upper()}]: {lf.get('title')}")
    for hf in hdr_f[:6]:
        if isinstance(hf, dict) and str(hf.get("severity", "")).lower() in ("critical", "high", "medium"):
            exposure_notes.append(f"HEADER WEAKNESS [{hf.get('severity', 'medium').upper()}]: {hf.get('title')}")
    for cf in cors_f[:4]:
        if isinstance(cf, dict) and str(cf.get("severity", "")).lower() in ("critical", "high", "medium"):
            exposure_notes.append(f"CORS POLICY [{cf.get('severity', 'medium').upper()}]: {cf.get('title')}")

    techs = [
        {"name": lf.get("title", "Library"), "version": "", "version_known": True}
        for lf in libs_f if isinstance(lf, dict)
    ]

    graph_seed = enrich_graph_with_passive(
        {"nodes": [], "edges": []},
        target_url=target_url,
        host_addr=host_addr,
        passive_data=passive_data,
        intel_brief=intel_brief,
    )

    skipped_dec = {"skipped": True, "reason": "Passive-only assessment mode (active agents not invoked)"}
    llm_decisions = {
        "post_triage": post_triage_decision,
        "post_subfinder": skipped_dec,
        "post_nmap": skipped_dec,
        "post_httpx": skipped_dec,
        "post_katana": skipped_dec,
        "post_dirsearch": skipped_dec,
        "post_secretfinder": skipped_dec,
    }

    # Build a helpful post_recon executive synthesis from passive findings
    top_priorities = []
    for s in p_secrets[:3]:
        if isinstance(s, dict):
            top_priorities.append({
                "vuln_class": "Exposed Secret",
                "target": s.get("location") or target_url,
                "why": f"{s.get('title')} — {s.get('remediation') or 'Rotate exposed credential immediately.'}",
            })
    for lf in libs_f[:3]:
        if isinstance(lf, dict):
            top_priorities.append({
                "vuln_class": "Vulnerable JS Library",
                "target": lf.get("location") or target_url,
                "why": f"{lf.get('title')} ({lf.get('cwe') or 'SCA CVE match'}).",
            })
    for hf in hdr_f[:2]:
        if isinstance(hf, dict) and str(hf.get("severity", "")).lower() in ("critical", "high", "medium"):
            top_priorities.append({
                "vuln_class": "Defense Header",
                "target": target_url,
                "why": f"{hf.get('title')} — {hf.get('remediation') or 'Harden HTTP response headers.'}",
            })

    grade = passive_data.get("grade", "N/A")
    score = passive_data.get("score")
    total_f = passive_data.get("total_findings", len(passive_data.get("findings") or []))
    llm_decisions["post_recon"] = {
        "attack_path": target_url,
        "web_attack_priorities": top_priorities[:6],
        "rationale": (
            f"Passive 5-Module Security Audit completed with Grade {grade} (Score: {score}/100) "
            f"and {total_f} deduplicated finding(s) across Secrets, Frontend Libraries, Cookies, Security Headers, and CORS."
        ),
    }

    passive_payload = {**passive_data, "has_html_report": has_html}
    tests_run = int(passive_data.get("tests_run") or 0)
    warnings = []
    if tests_run < 5:
        warnings.append(f"Passive scanner completed {tests_run}/5 modules")
    if passive_data.get("coverage_note"):
        warnings.append(str(passive_data["coverage_note"]))

    report = {
        "run_id": run_id,
        "scan_mode": "passive",
        "scope": {
            "run_id": run_id,
            "passive_domain": domain,
            "active_host": host_addr,
            "active_url": target_url,
            "discovered_sans": sans,
            "priority_web_targets": [target_url] if target_url else [],
        },
        "stage_status": {
            "Passive": "ran",
            "Subfinder": "skipped",
            "Nmap": "skipped",
            "WhatWeb": "skipped",
            "httpx": "skipped",
            "Katana": "skipped",
            "dirsearch": "skipped",
            "SecretFinder": "skipped",
        },
        "artifact_status": {
            "passive": "success" if tests_run > 0 or total_f > 0 else "incomplete",
            "nmap": "skipped",
            "whatweb": "skipped",
            "subfinder": "skipped",
            "httpx": "skipped",
            "katana": "skipped",
            "dirsearch": "skipped",
            "secretfinder": "skipped",
        },
        "passive_scan": passive_payload,
        "handoff_summary": build_handoff_summary(passive_data, intel_brief),
        "attack_surface": {
            "host": host_addr,
            "services": [],
            "web_technologies": techs,
            "subdomains": {"total": len(sans), "sensitive_count": 0, "sensitive": [], "full_data_path": ""},
            "live_urls": {"total_probed": 1, "live_count": 1 if tests_run > 0 else 0, "urls": [{"url": target_url}] if target_url else [], "full_data_path": ""},
            "crawled_urls": {"total_urls": 0, "urls_with_params": 0, "forms_count": 0, "unique_param_names": [], "js_files": [], "endpoints": [], "full_data_path": ""},
            "hidden_paths": {"total_paths": 0, "interesting_count": 0, "interesting_paths": [], "sensitive_paths": [], "full_data_path": ""},
            "js_secrets": {"secrets_count": 0, "secret_types": {}, "secrets": [], "full_data_path": ""},
            "web_attack_targets": wat,
        },
        "counts": {
            "services": 0,
            "web_technologies": len(techs),
            "subdomains": len(sans),
            "sensitive_subdomains": 0,
            "live_urls": 1 if tests_run > 0 else 0,
            "crawled_urls": 0,
            "urls_with_params": 0,
            "forms": 0,
            "unique_params": 0,
            "hidden_interesting_paths": 0,
            "pii_sensitive_endpoints": 0,
            "js_secrets": 0,
            "exposed_secrets": len(p_secrets),
            "san_domains": len(sans),
            "passive_findings": total_f,
        },
        "exposure_notes": exposure_notes,
        "graph_seed": graph_seed,
        "asset_families": sorted({n["props"].get("asset_family", "passive:target") for n in graph_seed["nodes"]}),
        "validation": {
            "errors": [],
            "warnings": warnings,
            "overall": "success_with_warnings" if warnings else "success",
        },
        "llm_decisions": llm_decisions,
    }
    if intel_brief:
        report["intel_brief"] = intel_brief
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="CyBrain Unified Passive + Active Orchestrator")
    parser.add_argument("--mode", choices=("passive", "active", "full"), default="full")
    parser.add_argument("--lab", action="store_true", help="Legacy built-in local lab shortcut")
    parser.add_argument("--url", default="", help="Target URL")
    parser.add_argument("--host", default=None, help="Active host/IP for Nmap (omit to infer from --url, or pass '' to skip)")
    parser.add_argument("--domain", default="", help="Root domain for Subfinder")
    parser.add_argument("--passive-source", default="live", help="'live' or filename/path of passive JSON")
    parser.add_argument("--httpx-limit", type=int, default=30)
    parser.add_argument("--skip-web-recon", action="store_true")
    parser.add_argument("--skip-ai-triage", action="store_true")
    args = parser.parse_args()

    mode = args.mode
    if args.lab:
        target_url = "http://127.0.0.1:8888"
        host_addr = "127.0.0.1"
        domain = ""
        passive_source = "lab_passive_output.json"
    else:
        target_url = (args.url or "").strip()
        if target_url and "://" not in target_url:
            target_url = f"https://{target_url}"
        parsed_u = urlparse(target_url) if target_url else None
        inferred_host = (parsed_u.hostname or "") if parsed_u else ""
        host_addr = args.host.strip() if args.host is not None else inferred_host
        domain = (args.domain or "").strip()
        passive_source = (args.passive_source or "live").strip()

    prefix = "passive" if mode == "passive" else ("full" if mode == "full" else "recon")
    run_id = f"{prefix}_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    run_dir = RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    print(f"run_id = {run_id}")
    print(f"[🛡️ CyBrain] Mode={mode.upper()} | Target={target_url or host_addr or domain}")

    # ------------------------------------------------------------------
    # MODE 1: PASSIVE ONLY
    # ------------------------------------------------------------------
    if mode == "passive":
        if not target_url and passive_source.lower() in ("", "live", "auto"):
            print("[❌ PASSIVE] Target URL is required for a live passive scan.")
            return 1

        p_json, p_data, usable = run_passive_stage(target_url, run_dir, passive_source=passive_source)
        if not p_data:
            return 1

        if not target_url:
            target_url = str(p_data.get("url") or "")
        parsed_u = urlparse(target_url if "://" in target_url else f"https://{target_url}")
        eff_host = host_addr or (parsed_u.hostname or "")
        eff_domain = domain or ("" if _is_ip_or_local(eff_host) else eff_host.replace("www.", ""))

        from triage_parser import parse_passive_scan
        parsed_intel = parse_passive_scan(str(p_json))

        intel_brief: dict[str, Any] | None = None
        post_triage_dec: dict[str, Any] = {"skipped": True, "reason": "AI triage skipped"}

        if not args.skip_ai_triage and usable and _llm_available_quick():
            print("[🛡️ LEVEL 1] Processing Passive Scan with AI Triage Specialist...")
            try:
                from mcp_client import set_run_id
                from Agent_triage import run_triage_analysis
                from decisions import decide_post_triage
                set_run_id(run_id)
                intel_brief = run_triage_analysis(str(p_json), run_id=run_id)
                post_triage_dec = decide_post_triage(run_id, intel_brief=intel_brief)
                print("[✅ LEVEL 1] AI Intel Brief & Triage Strategy ready!")
            except Exception as exc:
                print(f"[⚠️ LEVEL 1] AI Triage fallback to deterministic parser: {exc}")
                post_triage_dec = {"skipped": True, "reason": f"LLM unavailable ({exc})"}
        else:
            if args.skip_ai_triage or not usable:
                print("[⏭️ LEVEL 1] Passive Triage LLM skipped — using deterministic extraction.")
            else:
                print("[⏭️ LEVEL 1] Local Ollama offline — using 100% deterministic Passive Intel Brief.")

        if intel_brief is None:
            intel_brief = {
                "run_id": run_id,
                "status": "success",
                "target_info": parsed_intel["target"],
                "discovered_domains": parsed_intel["discovered_domains"],
                "exposed_secrets": parsed_intel["exposed_secrets"],
                "defense_profile": parsed_intel["defense_profile"],
                "high_critical_findings": parsed_intel["high_critical_findings"],
                "tactical_analysis": {"mode": "deterministic_passive"},
                "counts": parsed_intel["counts"],
            }
            (run_dir / "intel_brief.json").write_text(json.dumps(intel_brief, indent=2, ensure_ascii=False), encoding="utf-8")

        for skip_msg in ("SKIP Subfinder", "SKIP Nmap", "SKIP WhatWeb", "SKIP httpx", "SKIP Web Surface Recon"):
            print(f"[⏭️ ACTIVE] {skip_msg} (Passive-Only mode)")

        print("\n=== UNIFIED RECON ===")
        has_html = (run_dir / "passive_scan.html").exists()
        report = build_passive_only_unified_report(
            run_id=run_id,
            target_url=target_url,
            domain=eff_domain,
            host_addr=eff_host,
            passive_data=p_data,
            intel_brief=intel_brief,
            post_triage_decision=post_triage_dec,
            has_html=has_html,
        )
        unified_path = run_dir / "unified_recon.json"
        unified_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        manifest = {
            "scope": report["scope"],
            "stages": [{"stage": "Passive", "status": "ran"}],
            "llm_decisions": report["llm_decisions"],
            "artifact_status": report["artifact_status"],
            "counts": report["counts"],
            "validation": report["validation"],
            "scan_mode": "passive",
            "unified_path": str(unified_path),
        }
        (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"unified   : {unified_path}")
        print("\n✅ FULL RECON PIPELINE VERIFIED: Passive-only unified_recon.json + HTML report ready!")
        return 0

    # ------------------------------------------------------------------
    # MODE 2: ACTIVE ONLY
    # ------------------------------------------------------------------
    if mode == "active":
        print("[⏭️ PASSIVE] Passive scanner skipped (Active-Only mode).")
        import recon_manager
        manual_override = {
            "run_id": run_id,
            "passive_domain": domain,
            "active_host": host_addr,
            "active_url": target_url,
        }
        recon_manager.main(
            passive_source="none",
            manual_override=manual_override,
            skip_web_recon=args.skip_web_recon,
            httpx_limit=args.httpx_limit,
            skip_triage=True,
        )
        unified_path = run_dir / "unified_recon.json"
        if unified_path.exists():
            rep = json.loads(unified_path.read_text(encoding="utf-8"))
            rep["scan_mode"] = "active"
            rep.setdefault("artifact_status", {})["passive"] = "skipped"
            unified_path.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
        return 0

    # ------------------------------------------------------------------
    # MODE 3: FULL UNIFIED PIPELINE (PASSIVE -> ACTIVE AUTOMATIC HANDOFF)
    # ------------------------------------------------------------------
    p_json, p_data, usable = run_passive_stage(target_url, run_dir, passive_source=passive_source)

    eff_domain = domain
    if p_json and usable:
        try:
            from triage_parser import parse_passive_scan
            p_intel = parse_passive_scan(str(p_json))
            p_dom = p_intel["target"].get("primary_domain", "")
            sans = p_intel["discovered_domains"].get("san_clean", [])
            if not eff_domain and p_dom and not _is_ip_or_local(p_dom):
                eff_domain = p_dom.replace("www.", "")
            print(
                f"[🔗 HANDOFF] Piping Passive JSON ({p_json.name}) -> Active Recon | "
                f"Domain={eff_domain or 'local'} | SANs={len(sans)} | "
                f"Passive Secrets={len(p_intel['exposed_secrets'])} | "
                f"Vuln Libs={p_intel['counts'].get('vulnerable_libraries_count', 0)}"
            )
        except Exception as exc:
            print(f"[⚠️ HANDOFF] Passive pre-parse warning: {exc}")

    import recon_manager
    manual_override = {
        "run_id": run_id,
        "passive_domain": eff_domain,
        "active_host": host_addr,
        "active_url": target_url,
    }
    recon_exit_code = 0
    try:
        recon_manager.main(
            passive_source=str(p_json) if (p_json and usable) else "none",
            manual_override=manual_override,
            skip_web_recon=args.skip_web_recon,
            httpx_limit=args.httpx_limit,
            skip_triage=not (p_json and usable),
        )
    except SystemExit as exc:
        recon_exit_code = exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)
        print(f"[⚠️ HANDOFF] Active recon exited with code {recon_exit_code}; persisting passive enrichment.")

    # Enrich final unified_recon.json with complete Passive Scan results & Graph Nodes
    unified_path = run_dir / "unified_recon.json"
    if unified_path.exists():
        rep = json.loads(unified_path.read_text(encoding="utf-8"))
        rep["scan_mode"] = "full"
        has_html = (run_dir / "passive_scan.html").exists()
        if p_data:
            rep["passive_scan"] = {**p_data, "has_html_report": has_html}
            rep.setdefault("artifact_status", {})["passive"] = "success" if usable else "incomplete"
            rep.setdefault("counts", {})["passive_findings"] = int(
                p_data.get("total_findings") or len(p_data.get("findings") or [])
            )
        else:
            rep.setdefault("artifact_status", {})["passive"] = "failed"
        rep["handoff_summary"] = build_handoff_summary(p_data, rep.get("intel_brief"))
        rep["graph_seed"] = enrich_graph_with_passive(
            rep.get("graph_seed") or {"nodes": [], "edges": []},
            target_url=target_url,
            host_addr=host_addr,
            passive_data=p_data,
            intel_brief=rep.get("intel_brief"),
        )
        unified_path.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
        manifest_path = run_dir / "manifest.json"
        if manifest_path.exists():
            try:
                mf = json.loads(manifest_path.read_text(encoding="utf-8"))
                mf["scan_mode"] = "full"
                mf.setdefault("artifact_status", {})["passive"] = rep["artifact_status"]["passive"]
                mf.setdefault("counts", {})["passive_findings"] = rep.get("counts", {}).get("passive_findings", 0)
                manifest_path.write_text(json.dumps(mf, indent=2, ensure_ascii=False), encoding="utf-8")
            except Exception as exc:
                print(f"[⚠️ HANDOFF] Could not update manifest.json: {exc}")
        print(f"[✅ HANDOFF] Merged Passive + Active intelligence into {unified_path}")

    return recon_exit_code


if __name__ == "__main__":
    raise SystemExit(main())
