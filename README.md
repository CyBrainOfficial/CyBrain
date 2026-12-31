<div align="center">

# CyBrain

**A Unified Passive & Active Multi-Agent Security Assessment Platform**

*Graduation Project — Alexandria University, Faculty of Computers and Data Science (FCDS)*

[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://docs.python.org/3.12/)
[![CrewAI](https://img.shields.io/badge/CrewAI-1.15%2B-FF2A4D?style=for-the-badge)](https://docs.crewai.com/)
[![Ollama qwen2.5:7b](https://img.shields.io/badge/Ollama-qwen2.5%3A7b-111111?style=for-the-badge&logo=ollama&logoColor=white)](https://ollama.com/library/qwen2.5)
[![FastMCP SSE :8000](https://img.shields.io/badge/FastMCP-SSE%20%3A8000-0F172A?style=for-the-badge)](kali_server/server.py)
[![Web UI :8050](https://img.shields.io/badge/Starlette_UI-%3A8050-B91C38?style=for-the-badge)](windows_brain/dashboard.py)
[![Authorized Labs Only](https://img.shields.io/badge/Scope-Authorized%20Labs%20Only-991B1B?style=for-the-badge)](SECURITY.md)
[![GP1 Report](https://img.shields.io/badge/Docs-GP1%20Report-1D4ED8?style=for-the-badge)](docs/CyBrainGraduationProjectReport.pdf)
[![Setup Guide](https://img.shields.io/badge/Guide-Quick%20Setup-15803D?style=for-the-badge)](README_SETUP.md)

<br/>

[Overview](#overview) • [Architecture](#architecture) • [Pipeline](#end-to-end-recon-pipeline-level-1--level-2a) • [Core Modules](#core-modules) • [Quick Start](#quick-start) • [Documentation](#documentation) • [Security Policy](SECURITY.md)

</div>

---

## Overview

**CyBrain** combines **Level 1 passive triage** with a **Level 2A 7-tool active reconnaissance pipeline** orchestrated by **8 CrewAI agents** powered locally by **Ollama (`qwen2.5:7b`)** over a **FastMCP SSE** bridge to **Kali Linux**. An **8-point LLM decision loop** (`decisions.py`) steers priorities between stages, dual-side `safety_guard.py` checks enforce scope and SSRF boundaries on both Windows and Kali, and a deterministic Python merge engine normalizes tool artifacts into `unified_recon.json` and Neo4j-ready attack-graph seeds (`graph_seed`) with zero LLM token overhead.

> **Scope Notice:** This repository implements the **non-exploitative reconnaissance & attack-surface mapping phase** for authorized local security labs. See [SECURITY.md](SECURITY.md).

---

## Architecture

![CyBrain — Architecture & Data Flow](docs/cybrain_architecture.jpg)

---

## End-to-End Recon Pipeline (Level 1 + Level 2A)

```mermaid
flowchart LR
    A["Passive JSON\n(optional)"] --> B["L1 Triage\ntriage_parser +\nAgent_triage"]
    B --> C["Discovery\nSubfinder | Nmap\nWhatWeb"]
    C --> D["Live Filter\nhttpx"]
    D --> E["Surface & Secrets\nKatana -fx | dirsearch\nSecretFinder"]
    E --> F["Merge & Graph\nrecon_merge.py (0 tok)\nNeo4j graph_seed"]
    B -. "8-Point LLM\nDecisions" .-> C
    C -. "decisions.py" .-> D
    D -. "post_httpx\nsteering" .-> E
    E -. "post_recon" .-> F
```

---

## Core Modules

| Layer | Module(s) | Role |
| --- | --- | --- |
| **Level 1 Triage** | [`triage_parser.py`](windows_brain/triage_parser.py), [`Agent_triage.py`](windows_brain/Agent_triage.py) | Deterministic passive JSON extraction and CrewAI `intel_brief.json` synthesis |
| **Orchestration** | [`recon_manager.py`](windows_brain/recon_manager.py), [`mcp_client.py`](windows_brain/mcp_client.py) | Unified `run_id` pipeline runner, FastMCP SSE client, and local Ollama LLM factory |
| **LLM Steering** | [`decisions.py`](windows_brain/decisions.py) | 8-point real-time decision loop (`post_triage`, `post_subfinder`, `post_nmap`, `post_httpx`, `post_katana`, `post_dirsearch`, `post_secretfinder`, `post_recon`) |
| **7 Recon Agents** | [`Agent_subdomain.py`](windows_brain/Agent_subdomain.py), [`Agent_nmap.py`](windows_brain/Agent_nmap.py), [`Agent_whatweb.py`](windows_brain/Agent_whatweb.py), [`Agent_httpx.py`](windows_brain/Agent_httpx.py), [`Agent_katana.py`](windows_brain/Agent_katana.py), [`Agent_dirsearch.py`](windows_brain/Agent_dirsearch.py), [`Agent_secretfinder.py`](windows_brain/Agent_secretfinder.py) | Tool-calling CrewAI specialists covering asset discovery, liveness probing, crawling, hidden paths, and JS secrets |
| **Dual Gatekeeper** | [`windows_brain/safety_guard.py`](windows_brain/safety_guard.py), [`kali_server/safety_guard.py`](kali_server/safety_guard.py) | Identical scope allowlist and SSRF validation enforced on both Windows and Kali |
| **Kali MCP Server** | [`server.py`](kali_server/server.py), [`parsers.py`](kali_server/parsers.py) | FastMCP SSE (`:8000`) tool server with `run_id` validation, headless `stdin=DEVNULL`, and structured JSON parsers |
| **Merge & Graph** | [`recon_merge.py`](windows_brain/recon_merge.py) | Deterministic zero-token merge, scope-filtered target classes, `unified_recon.json`, and Neo4j `graph_seed` |
| **Web Command UI** | [`dashboard.py`](windows_brain/dashboard.py), [`ui/`](windows_brain/ui/) | Simplified black-and-crimson Starlette dashboard (`:8050`) with live SSE progress, results, labs, and paper table |

---

## Quick Start

> Full step-by-step instructions (including Docker practice labs and WSL2 networking notes) are in [README_SETUP.md](README_SETUP.md).

### 1. Kali Linux / WSL2 (`kali_server/`)

```bash
sudo apt-get update && sudo apt-get install -y nmap whatweb dirsearch subfinder httpx-toolkit katana python3-venv git
sudo git clone --depth 1 https://github.com/m4ll0k/SecretFinder.git /opt/SecretFinder
python3 -m venv ~/mcp_env && source ~/mcp_env/bin/activate
pip install -r kali_server/requirements_kali.txt
python server.py </dev/null
```

### 2. Windows Orchestrator & Web UI (`windows_brain/`)

```powershell
ollama pull qwen2.5:7b
ollama cp qwen2.5:7b qwen2.5

cd windows_brain
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements_windows.txt
$env:KALI_IP = "<your-kali-ip>"

# Offline regression suite (no Kali/Ollama needed)
python test_full_recon_integration.py

# Launch simplified black-and-crimson Web UI at http://127.0.0.1:8050
python dashboard.py
```

Or double-click [**`START_DASHBOARD.bat`**](START_DASHBOARD.bat) (`http://127.0.0.1:8050`) / [**`START_CLI_LAB.bat`**](START_CLI_LAB.bat).

---

## Documentation

| Document | Description |
| --- | --- |
| [**GP1 Report (PDF)**](docs/CyBrainGraduationProjectReport.pdf) | Full CyBrain Graduation Project I report |
| [**Final 11-Test Report (PDF)**](docs/CyBrain_Final_11_Tests_Report.pdf) | Text-and-tables empirical summary across 11 live recon runs |
| [**Passive Scanner Report (PDF)**](docs/Passive_Scanner_Evaluation_Report.pdf) | Level 1 passive scanner evaluation report |
| [**Enterprise Lab Guide**](docs/ENTERPRISE_LAB_GUIDE.md) | NexusCorp multi-tier L1 + L2A local lab workflow guide |
| [**Setup Guide**](README_SETUP.md) | Complete Kali/WSL2, Windows, Ollama, and Docker setup guide |
| [**Security Policy**](SECURITY.md) | Authorized scope, non-exploitative boundary, and dual gatekeeper controls |

---

## Repository Structure

```text
CyBrain/
├── README.md                              # Project overview & architecture
├── README_SETUP.md                        # Full teammate setup guide
├── SECURITY.md                            # Authorized scope & safety policy
├── START_DASHBOARD.bat                    # 1-click Web UI launcher (:8050)
├── START_CLI_LAB.bat                      # 1-click local lab CLI runner
├── benchmarks/
│   ├── wave1_suite_summary.json           # Wave 1 lab summary data
│   └── wave2_suite_summary.json           # Wave 2 lab summary data
├── kali_server/
│   ├── server.py                          # FastMCP SSE server (:8000)
│   ├── parsers.py                         # Subprocess wrappers & JSON parsers
│   ├── safety_guard.py                    # Scope & SSRF gatekeeper
│   ├── mega_vuln_lab.py                   # Built-in local vulnerable mock lab
│   ├── mega_enterprise_lab.py             # NexusCorp multi-tier L1+L2A lab
│   └── requirements_kali.txt              # Kali + SecretFinder Python deps
├── windows_brain/
│   ├── Agent_triage.py                    # Level 1 passive triage agent
│   ├── Agent_{subdomain,nmap,whatweb,httpx,katana,dirsearch,secretfinder}.py
│   ├── decisions.py                       # 8-point LLM decision engine
│   ├── recon_manager.py                   # Pipeline orchestrator
│   ├── recon_merge.py                     # Deterministic merge + graph_seed
│   ├── triage_parser.py                   # Passive JSON extractor
│   ├── mcp_client.py                      # FastMCP SSE + Ollama LLM factory
│   ├── safety_guard.py                    # Mirrored scope gatekeeper
│   ├── dashboard.py                       # Starlette UI backend (:8050)
│   ├── ui/                                # Minimal black & crimson SPA
│   ├── *_passive_output.json              # Local passive scan fixtures
│   ├── test_full_recon_integration.py     # Offline integration test suite
│   └── requirements_windows.txt           # Windows Python deps
└── docs/
    ├── cybrain_architecture.jpg           # Architecture & data flow poster
    ├── CyBrain_Final_11_Tests_Report.pdf  # Final 11-test report (text & tables)
    ├── Passive_Scanner_Evaluation_Report.pdf
    ├── CyBrainGraduationProjectReport.pdf # Graduation Project I report
    └── ENTERPRISE_LAB_GUIDE.md
```

---

## Authorized Use & Ethics

CyBrain is built strictly for **academic research and authorized local testing**. Read [SECURITY.md](SECURITY.md) before running any scan. Dual-side scope validation is enforced by [`windows_brain/safety_guard.py`](windows_brain/safety_guard.py) and [`kali_server/safety_guard.py`](kali_server/safety_guard.py) before tool execution. Never run active reconnaissance against systems you do not own or have explicit written permission to test.
