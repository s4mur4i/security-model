"""Stage 1 (deterministic, offline): scan the authoritative processed CVE store
E:\\model\\data\\processed\\cve\\<year>\\CVE-*.json and extract NVD-CPE entries
(`affected_cpes`) for a fixed list of seed products (and their compound
sub-products such as nginx_ui / jquery_ui). Writes a compact cache:
  _cache/cpe_seed_index.json.gz  = {"entries": [[cve, vendor, product, range], ...],
                                    "n_files": int, "seeds": [...]}
Does NOT touch the retriever, Chroma, or fts.sqlite.
"""
import gzip
import json
import os
import sys
from multiprocessing import Pool

CVE_ROOT = r"E:\model\data\processed\cve"
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_cache")
OUT = os.path.join(OUT_DIR, "cpe_seed_index.json.gz")

# Seed CPE product tokens (chosen a priori by the labeler, not from retriever output).
SEEDS = [
    "nginx", "http_server", "mediawiki", "openssl", "openssh", "tomcat", "struts",
    "log4j", "wordpress", "drupal", "joomla!", "phpmyadmin", "jenkins", "gitlab",
    "confluence", "confluence_server", "grafana", "elasticsearch", "kibana", "redis",
    "curl", "libcurl", "sudo", "samba", "exim", "vsftpd", "proftpd", "postgresql",
    "mysql", "jquery", "django", "spring_framework", "activemq", "solr", "druid",
    "flink", "kafka", "airflow", "adminer", "webmin", "roundcube", "webmail",
    "zabbix", "moodle", "nextcloud_server", "gitea", "magento", "php", "node.js",
    "openvpn", "squid", "haproxy", "lighttpd", "dnsmasq", "bind", "memcached",
    "mongodb", "rabbitmq", "couchdb", "keycloak", "traefik", "varnish", "tcpdump",
    "wireshark", "imagemagick", "ffmpeg", "git", "vim", "bash", "glibc", "busybox",
    "dropbear_ssh", "pure-ftpd", "openldap", "cups", "postfix", "dovecot",
]
_SEED_SET = set(SEEDS)


def _keep(product: str) -> bool:
    p = (product or "").lower()
    if p in _SEED_SET:
        return True
    for s in SEEDS:
        if len(s) >= 3 and (p.startswith(s + "_") or p.startswith(s + "-")):
            return True
    return False


def scan_year(ydir: str):
    rows = []
    n = 0
    for name in sorted(os.listdir(ydir)):
        if not name.endswith(".json"):
            continue
        n += 1
        try:
            with open(os.path.join(ydir, name), encoding="utf-8") as f:
                d = json.load(f)
        except Exception:
            continue
        cid = d.get("id") or name[:-5]
        for e in d.get("affected_cpes") or []:
            prod = str(e.get("product") or "").lower()
            if _keep(prod):
                rows.append([cid, str(e.get("vendor") or "").lower(), prod, str(e.get("range") or "")])
    return n, rows


def main():
    years = sorted(os.path.join(CVE_ROOT, y) for y in os.listdir(CVE_ROOT)
                   if os.path.isdir(os.path.join(CVE_ROOT, y)))
    with Pool(min(8, os.cpu_count() or 2)) as pool:
        res = pool.map(scan_year, years)
    n_files = sum(r[0] for r in res)
    entries = sorted({tuple(x) for r in res for x in r[1]})
    os.makedirs(OUT_DIR, exist_ok=True)
    with gzip.open(OUT, "wt", encoding="utf-8") as f:
        json.dump({"n_files": n_files, "seeds": SEEDS, "entries": [list(e) for e in entries]}, f)
    print(f"files={n_files} entries={len(entries)} -> {OUT}")


if __name__ == "__main__":
    sys.exit(main())
