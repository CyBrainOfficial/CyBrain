# Security Policy — CyBrain

**CyBrain** is an academic graduation project developed at **Alexandria University, Faculty of Computers and Data Science (FCDS)**. This policy defines the authorized usage boundary, built-in safety controls, and vulnerability-reporting process for this repository.

---

## 1. Authorized Testing Scope

- **Authorized targets only:** Use CyBrain exclusively against systems you own or have explicit written permission to assess (such as local Docker labs, `mega_vuln_lab.py`, and `mega_enterprise_lab.py`).
- **No unauthorized public scanning:** Never run active reconnaissance (`Nmap`, `WhatWeb`, `httpx`, `Katana`, `dirsearch`, `SecretFinder`) against third-party or public infrastructure without written authorization.

---

## 2. Non-Exploitative Boundary

This repository implements **Level 1 (Passive Triage)** and **Level 2A (Active Reconnaissance & Attack-Surface Mapping)** only:

- No exploit payloads are executed.
- No privilege escalation, credential stuffing, or destructive actions are performed.
- Outputs (`unified_recon.json`, `manifest.json`, Neo4j `graph_seed`) represent candidate attack surface for authorized review rather than confirmed vulnerabilities.

---

## 3. Built-In Dual-Side Safety Controls

CyBrain enforces scope and input validation on **both** sides of the Windows ↔ Kali FastMCP bridge:

1. **Dual-Side Scope & SSRF Gatekeeper:** Identical copies of `safety_guard.py` run on the orchestrator and the MCP server:
   - [`windows_brain/safety_guard.py`](windows_brain/safety_guard.py)
   - [`kali_server/safety_guard.py`](kali_server/safety_guard.py)
2. **Run Identifier Validation:** [`kali_server/server.py`](kali_server/server.py) validates optional `run_id` parameters via `_validate_optional_run_id()` across MCP tools before persisting or reading run artifacts.
3. **Headless Subprocess Safety:** [`kali_server/parsers.py`](kali_server/parsers.py) passes `stdin=subprocess.DEVNULL` to tool subprocesses to avoid blocking on stdin EOF in headless environments.
4. **Scope-Filtered Classification:** [`windows_brain/recon_merge.py`](windows_brain/recon_merge.py) filters external-origin URLs using `allowed_hosts` / `passive_domain` so third-party URLs scraped during crawling do not pollute target queues.

---

## 4. Safe Local Lab Operation

- **Loopback defaults:** Both built-in local testbeds ([`kali_server/mega_vuln_lab.py`](kali_server/mega_vuln_lab.py) and [`kali_server/mega_enterprise_lab.py`](kali_server/mega_enterprise_lab.py)) bind to `127.0.0.1` by default. Only pass `--host 0.0.0.0` inside an isolated VM/WSL2 lab network.
- **Container resource limits:** Aggressive `dirsearch` concurrency can exhaust memory on small containers (e.g., default Node.js V8 heap in OWASP Juice Shop). Allocate sufficient memory (such as `NODE_OPTIONS=--max-old-space-size=2048`) and run labs on an isolated bridge network.
- **Local AV heuristic false positive:** Endpoint security tools (e.g., Kaspersky Safe Browsing) may flag `GET http://127.0.0.1:8050/api/status` as a Low-severity RiskTool heuristic because the local JSON payload lists recon tool names alongside a Python command line. If needed, trust only `http://127.0.0.1:8050/*` rather than disabling antivirus protections globally.

---

## 5. Reporting Security Issues

If you discover a security bug or scope-bypass issue in CyBrain itself:

- **Do not** disclose exploit details targeting real external systems.
- Open a private **GitHub Security Advisory** (preferred) or an issue on **[CyBrainOfficial/CyBrain](https://github.com/CyBrainOfficial/CyBrain/issues)** describing:
  - Affected file and function
  - Minimal local reproduction steps
  - Expected vs. actual safety-guard behavior

The CyBrain FCDS Graduation Project team will triage reports on a best-effort academic basis.
