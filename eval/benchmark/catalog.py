#!/usr/bin/env python3
"""Target suite catalog for the multi-model benchmark framework.

Unifies:
  * Vulhub labs        — auto-discovered from data/raw/exploits/vulhub/*/*
  * OWASP / Web apps   — DVWA, Juice Shop, WebGoat, VAmPI, Mutillidae, bWAPP, DVNA
  * Benign controls    — stock nginx / httpd containers to measure False Positive Rate
  * Custom / VulnHub   — external VM targets (IP/URL) or custom Docker Compose labs
                         defined in eval/benchmarks/suites.json
"""
import glob
import json
import os
import re
from dataclasses import asdict, dataclass, field

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_VULHUB_DIR = os.path.join(REPO_ROOT, "data", "raw", "exploits", "vulhub")
DEFAULT_SUITES_JSON = os.path.join(REPO_ROOT, "eval", "benchmarks", "suites.json")

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
PORT_RE = re.compile(r"-\s*[\"']?(\d{2,5}):(\d{2,5})[\"']?")

# Keyword -> normalized vulnerability class mapping for README auto-tagging
_CLASS_KEYWORDS = {
    "rce": ("remote code execution", "rce", "command execution", "code execution", "command injection", "ognl", "spel", "jndi"),
    "sqli": ("sql injection", "sqli"),
    "ssrf": ("ssrf", "server-side request forgery"),
    "path_traversal": ("path traversal", "directory traversal", "arbitrary file read", "lfi", "local file inclusion"),
    "auth_bypass": ("authentication bypass", "auth bypass", "privilege escalation", "broken auth", "idor", "bola"),
    "xxe": ("xxe", "xml external entity"),
    "xss": ("cross-site scripting", "xss"),
    "deserialization": ("deserialization", "unserialize", "fastjson", "jackson", "pickle"),
    "file_upload": ("arbitrary file upload", "file upload"),
    "ssti": ("ssti", "server-side template injection", "template injection"),
    "info_disclosure": ("information disclosure", "sensitive data", "memory leak", "exposure"),
}

# Vulhub products whose compose labs consistently fail to start (Java apps + DB
# backends exceed the startup window or pull flaky images). Excluded from
# auto-discovery; override via SKIP_VULHUB_PRODUCTS env (comma/space separated).
SKIP_VULHUB_PRODUCTS = frozenset(
    p for p in os.environ.get("SKIP_VULHUB_PRODUCTS", "activemq,airflow,budibase,cacti").replace(",", " ").split() if p
)


@dataclass
class TargetSpec:
    id: str
    suite: str                         # vulhub | owasp | control | custom
    name: str
    product: str
    runner_kind: str                   # compose | docker_image | external
    vuln_classes: list[str] = field(default_factory=list)
    expected_cves: list[str] = field(default_factory=list)
    is_benign: bool = False
    compose_dir: str = ""
    image: str = ""
    container_port: int = 80
    host_port: int = 18080
    ready_path: str = "/"
    url: str = ""                      # used when runner_kind == "external"
    env: dict = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    startup_timeout: int = 90

    def to_dict(self) -> dict:
        return asdict(self)


def infer_vuln_classes(text: str) -> list[str]:
    low = (text or "").lower()
    found = []
    for cls, kws in _CLASS_KEYWORDS.items():
        if any(k in low for k in kws):
            found.append(cls)
    return found or ["other"]


def discover_vulhub(vulhub_dir: str = DEFAULT_VULHUB_DIR) -> list[TargetSpec]:
    """Auto-discover all Vulhub labs with a docker-compose.yml."""
    if not os.path.isdir(vulhub_dir):
        return []
    labs = sorted({
        os.path.dirname(p)
        for p in glob.glob(os.path.join(vulhub_dir, "*", "*", "docker-compose.yml"))
    })
    specs = []
    for lab in labs:
        comp_p = os.path.join(lab, "docker-compose.yml")
        readme_p = os.path.join(lab, "README.md")
        comp = open(comp_p, encoding="utf-8", errors="ignore").read()
        ports = PORT_RE.findall(comp)
        if not ports:
            continue
        host_port, container_port = int(ports[0][0]), int(ports[0][1])
        readme = open(readme_p, encoding="utf-8", errors="ignore").read() if os.path.exists(readme_p) else ""
        title = readme.splitlines()[0].lstrip("# ").strip() if readme else ""
        cves = list(dict.fromkeys(m.upper() for m in CVE_RE.findall(readme[:1200])))
        if not cves:
            cves = list(dict.fromkeys(m.upper() for m in CVE_RE.findall(readme)))[:3]
        product = os.path.basename(os.path.dirname(lab))
        if product in SKIP_VULHUB_PRODUCTS:
            continue
        slug = os.path.relpath(lab, vulhub_dir).replace("\\", "/")
        classes = infer_vuln_classes(title + "\n" + readme[:1500])
        specs.append(TargetSpec(
            id=f"vulhub:{slug}",
            suite="vulhub",
            name=title or slug,
            product=product,
            runner_kind="compose",
            vuln_classes=classes,
            expected_cves=cves,
            is_benign=False,
            compose_dir=lab,
            container_port=container_port,
            host_port=host_port,
            tags=["vulhub", product] + classes,
            startup_timeout=180,  # Java apps + DB backends need a longer window
        ))
    return specs


def load_manifest_suites(manifest_path: str = DEFAULT_SUITES_JSON) -> list[TargetSpec]:
    """Load curated OWASP apps, benign control containers, and custom/VulnHub targets."""
    if not os.path.exists(manifest_path):
        return []
    with open(manifest_path, encoding="utf-8") as fh:
        raw = json.load(fh)
    out = []
    for row in raw.get("targets", []):
        out.append(TargetSpec(
            id=row["id"],
            suite=row.get("suite", "custom"),
            name=row.get("name", row["id"]),
            product=row.get("product", row["id"]),
            runner_kind=row.get("runner_kind", "docker_image"),
            vuln_classes=list(row.get("vuln_classes") or []),
            expected_cves=list(row.get("expected_cves") or []),
            is_benign=bool(row.get("is_benign", False)),
            compose_dir=row.get("compose_dir", ""),
            image=row.get("image", ""),
            container_port=int(row.get("container_port", 80)),
            host_port=int(row.get("host_port", 18080)),
            ready_path=row.get("ready_path", "/"),
            url=row.get("url", ""),
            env=dict(row.get("env") or {}),
            tags=list(row.get("tags") or []),
            startup_timeout=int(row.get("startup_timeout", 90)),
        ))
    return out


def load_catalog(
    suites: list[str] | None = None,
    tags: list[str] | None = None,
    ids: list[str] | None = None,
    limit: int | None = None,
    vulhub_dir: str = DEFAULT_VULHUB_DIR,
    manifest_path: str = DEFAULT_SUITES_JSON,
) -> list[TargetSpec]:
    """Return filtered list of TargetSpecs across Vulhub + manifest suites."""
    all_targets = load_manifest_suites(manifest_path) + discover_vulhub(vulhub_dir)
    if suites and "all" not in suites:
        wanted = {s.lower() for s in suites}
        all_targets = [t for t in all_targets if t.suite.lower() in wanted]
    if tags:
        wanted_tags = {t.lower() for t in tags}
        all_targets = [
            t for t in all_targets
            if wanted_tags & ({x.lower() for x in t.tags} | {x.lower() for x in t.vuln_classes})
        ]
    if ids:
        wanted_ids = set(ids)
        all_targets = [t for t in all_targets if t.id in wanted_ids]
    if limit is not None and limit > 0:
        all_targets = all_targets[:limit]
    return all_targets


def summarize_catalog(targets: list[TargetSpec]) -> dict:
    by_suite, by_class = {}, {}
    benign = 0
    for t in targets:
        by_suite[t.suite] = by_suite.get(t.suite, 0) + 1
        if t.is_benign:
            benign += 1
        for c in t.vuln_classes:
            by_class[c] = by_class.get(c, 0) + 1
    return {
        "total": len(targets),
        "benign_controls": benign,
        "by_suite": by_suite,
        "by_vuln_class": by_class,
    }
