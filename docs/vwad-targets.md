# VWAD targets — additional test/verification sources beyond Vulhub

Research + implementation of additional vulnerable-target sources, complementing the
CVE-centric **Vulhub** suite with modern web/API applications.

## Research — alternatives to Vulhub

| Source | Kind | Self-hosted? | Notes |
|---|---|---|---|
| [VulnHub](https://www.vulnhub.com) | downloadable VMs | yes | huge library of vulnerable VM images (VirtualBox/VMware) |
| [LabVulnerabilities / VulnLab](https://github.com/AnonShield/LabVulnerabilities) | Docker compose | yes | 158+ containerized vulnerable services (OWASP, CVEs, DB, DevOps) |
| [OWASP VWAD](https://vwad.owasp.org) | directory | yes | catalog of vulnerable web apps, many Docker-based |
| [NodeGoat](https://github.com/OWASP/NodeGoat) | Docker compose | yes | Node.js/Express OWASP Top 10 |
| [dvws-node](https://github.com/snoopysecurity/dvws-node) | Docker compose | yes | Damn Vulnerable Web Services (API/web-service vulns) |
| [FaultShop](https://vwad.owasp.org/app/faultshop/) | Docker compose | yes | OWASP Top 10:2025 + API Top 10:2023 store |
| [RailsGoat](https://github.com/OWASP/railsgoat) | Docker compose | yes | Ruby on Rails OWASP Top 10 |
| [DVWS](https://github.com/interference-security/DVWS) | Docker image | yes | Damn Vulnerable Web Sockets |
| [Security Shepherd](https://github.com/OWASP/SecurityShepherd) | Docker image | yes | large OWASP training app |
| [Java Vulnerable Lab](https://github.com/CSPF-Founder/JavaVulnerableLab) | Docker compose | yes | Java web vulns |
| [Metasploitable 2/3](https://docs.rapid7.com/metasploit/metasploitable-2/) | VM | yes | prebuilt vulnerable VM |
| HackTheBox / TryHackMe / PortSwigger Academy | SaaS | no (account) | hosted ranges, not self-hosted |

**Decision:** the Docker-based sources fit the existing `runner_kind` model
(`compose` / `docker_image`) and are immediately automatable. VM sources (VulnHub,
Metasploitable) would need a new `vm_*` runner (VirtualBox/VMware automation) — noted
as future work.

## What was implemented

- **`eval/benchmark/catalog.py`**
  - `discover_compose_labs(lab_dir, suite)` — generalized compose discovery so any
    cloned lab collection (Vulhub, VulnLab, …) can be discovered without new code.
    `discover_vulhub` is now a thin wrapper.
  - `load_vwad_suites()` + `DEFAULT_VWAD_SUITES_JSON` — loads the curated VWAD manifest
    and resolves relative `compose_dir` against `REPO_ROOT`.
  - `load_catalog()` now returns **Vulhub + VWAD + manifest** targets.

- **`eval/benchmarks/vwad_suites.json`** — 7 curated VWAD targets (5 compose + 2
  docker_image) with ports, vuln classes, and tags.

- **`training/scripts/gen_vwad_trajectories.py`** — deterministic SAFE-scope trajectory
  generator: `httpx → nmap → ffuf/nikto → knowledge_lookup (OWASP WSTG) → write_report`
  for each target × vuln class (35 episodes). Wired into `run_phase.py phase3` and
  `trajectories_to_mlx.py` (`vwad_synthetic.jsonl`).

- **Tests** — `test_vwad_catalog_and_trajectories` (catalog loads, trajectories are
  schema-valid, ffuf + knowledge_lookup coverage). Full suite: **90 passing**.

## Setup — fetch the compose apps

The 5 `compose` apps need their source cloned (the 2 `docker_image` apps pull
automatically on first run). One-shot:

```powershell
.\scripts\fetch_vwad.ps1
```

or manually:

```powershell
git clone https://github.com/OWASP/NodeGoat.git               data/raw/exploits/vwad/nodegoat
git clone https://github.com/snoopysecurity/dvws-node.git      data/raw/exploits/vwad/dvws-node
git clone https://github.com/jaiswalakshansh/faultshop.git     data/raw/exploits/vwad/faultshop
git clone https://github.com/OWASP/railsgoat.git              data/raw/exploits/vwad/railsgoat
git clone https://github.com/CSPF-Founder/JavaVulnerableLab.git data/raw/exploits/vwad/java-vulnlab
```

## Run tests against them

```powershell
$env:TEMP = "E:\model\.state\tmp"; $env:TMP = "E:\model\.state\tmp"   # TEMP workaround
.\.venv\Scripts\python.exe -X utf8 -I eval/benchmark/run_benchmark.py --live --suites vwad --mode safe --max-steps 8 --models adapter:pentest-lora-v6
```

## Regenerate trajectories

```powershell
.\.venv\Scripts\python.exe -X utf8 -I training/scripts/gen_vwad_trajectories.py --force
```
