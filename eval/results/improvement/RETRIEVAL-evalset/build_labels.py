"""Deterministic builder for the labeled retrieval eval set (B08/B14).

Inputs (authoritative, local, read-only):
  * raw NVD API pages      E:\\model\\data\\raw\\cve\\nvd\\cves_*.json   (via scan_nvd.py cache)
  * processed CVE records  E:\\model\\data\\processed\\cve\\<yr>\\<id>.json (existence = retrievable)
  * knowledge corpus       E:\\model\\data\\processed\\rag\\knowledge_corpus.jsonl (metadata only)
NEVER imports agent/dispatch.py, never opens Chroma / fts.sqlite (no circularity).

Run:  python build_labels.py      (runs scan_nvd/scan_cpe first if caches are missing)
Outputs: labeled_queries.jsonl, sample_40.jsonl, label_stats.json
"""
import ast
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
CVE_ROOT = r"E:\model\data\processed\cve"
NVD_ROOT = r"E:\model\data\raw\cve\nvd"
KCORPUS = r"E:\model\data\processed\rag\knowledge_corpus.jsonl"
NVD_CACHE = os.path.join(HERE, "_cache", "nvd_seed_index.json.gz")
PROC_CACHE = os.path.join(HERE, "_cache", "cpe_seed_index.json.gz")
NOANS_CACHE = os.path.join(HERE, "_cache", "noanswer_check.json")

# ---------------------------------------------------------------- product groups
# gid: (family, display name, {(vendor, product)})   vendor "*" = any vendor
G = {
    "nginx": ("nginx", "nginx", {("f5", "nginx"), ("nginx", "nginx"), ("f5", "nginx_open_source")}),
    "nginx_ui": ("nginx", "nginx ui", {("*", "nginx_ui")}),
    "nginx_proxy_manager": ("nginx", "nginx proxy manager", {("*", "nginx_proxy_manager")}),
    "nginx_ingress_controller": ("nginx", "nginx ingress controller", {("*", "nginx_ingress_controller")}),
    "httpd": ("httpd", "Apache httpd", {("apache", "http_server")}),
    "mediawiki": ("mediawiki", "MediaWiki", {("mediawiki", "mediawiki")}),
    "openssl": ("openssl", "OpenSSL", {("openssl", "openssl")}),
    "openssh": ("openssh", "OpenSSH", {("openbsd", "openssh")}),
    "tomcat": ("tomcat", "Apache Tomcat", {("apache", "tomcat")}),
    "tomcat_native": ("tomcat", "Apache Tomcat Native", {("apache", "tomcat_native")}),
    "struts": ("struts", "Apache Struts", {("apache", "struts")}),
    "log4j": ("log4j", "Apache Log4j", {("apache", "log4j")}),
    "wordpress": ("wordpress", "WordPress", {("wordpress", "wordpress")}),
    "drupal": ("drupal", "Drupal", {("drupal", "drupal")}),
    "joomla": ("joomla", "Joomla", {("joomla", "joomla!")}),
    "phpmyadmin": ("phpmyadmin", "phpMyAdmin", {("phpmyadmin", "phpmyadmin")}),
    "jenkins": ("jenkins", "Jenkins", {("jenkins", "jenkins")}),
    "gitlab": ("gitlab", "GitLab", {("gitlab", "gitlab")}),
    "confluence": ("confluence", "Atlassian Confluence", {("atlassian", "confluence"), ("atlassian", "confluence_server"),
                                                           ("atlassian", "confluence_data_center")}),
    "grafana": ("grafana", "Grafana", {("grafana", "grafana")}),
    "elasticsearch": ("elastic", "Elasticsearch", {("elastic", "elasticsearch"), ("elasticsearch", "elasticsearch")}),
    "kibana": ("elastic", "Kibana", {("elastic", "kibana"), ("elasticsearch", "kibana")}),
    "redis": ("redis", "Redis", {("redis", "redis"), ("redislabs", "redis")}),
    "curl": ("curl", "curl", {("haxx", "curl"), ("haxx", "libcurl"), ("curl", "curl"), ("curl", "libcurl")}),
    "sudo": ("sudo", "sudo", {("todd_miller", "sudo"), ("sudo_project", "sudo"), ("sudo", "sudo")}),
    "samba": ("samba", "Samba", {("samba", "samba")}),
    "exim": ("exim", "Exim", {("exim", "exim"), ("university_of_cambridge", "exim")}),
    "proftpd": ("proftpd", "ProFTPD", {("proftpd", "proftpd"), ("proftpd_project", "proftpd")}),
    "postgresql": ("postgresql", "PostgreSQL", {("postgresql", "postgresql")}),
    "mysql": ("mysql", "MySQL", {("oracle", "mysql"), ("mysql", "mysql"), ("oracle", "mysql_server")}),
    "mysql_workbench": ("mysql", "MySQL Workbench", {("oracle", "mysql_workbench")}),
    "jquery": ("jquery", "jQuery", {("jquery", "jquery")}),
    "jquery_ui": ("jquery", "jQuery UI", {("*", "jquery_ui")}),
    "django": ("django", "Django", {("djangoproject", "django")}),
    "spring_framework": ("spring", "Spring Framework", {("vmware", "spring_framework"), ("pivotal_software", "spring_framework"),
                                                       ("springsource", "spring_framework")}),
    "activemq": ("activemq", "Apache ActiveMQ", {("apache", "activemq")}),
    "solr": ("solr", "Apache Solr", {("apache", "solr")}),
    "airflow": ("airflow", "Apache Airflow", {("apache", "airflow")}),
    "webmin": ("webmin", "Webmin", {("webmin", "webmin")}),
    "roundcube": ("roundcube", "Roundcube Webmail", {("roundcube", "webmail"), ("roundcube", "roundcube_webmail")}),
    "zabbix": ("zabbix", "Zabbix", {("zabbix", "zabbix")}),
    "moodle": ("moodle", "Moodle", {("moodle", "moodle")}),
    "nextcloud": ("nextcloud", "Nextcloud Server", {("nextcloud", "nextcloud_server")}),
    "gitea": ("gitea", "Gitea", {("gitea", "gitea")}),
    "php": ("php", "PHP", {("php", "php")}),
    "node.js": ("nodejs", "Node.js", {("nodejs", "node.js")}),
    "openvpn": ("openvpn", "OpenVPN", {("openvpn", "openvpn")}),
    "openvpn_access_server": ("openvpn", "OpenVPN Access Server", {("openvpn", "openvpn_access_server")}),
    "squid": ("squid", "Squid proxy", {("squid-cache", "squid"), ("squid", "squid")}),
    "haproxy": ("haproxy", "HAProxy", {("haproxy", "haproxy")}),
    "lighttpd": ("lighttpd", "lighttpd", {("lighttpd", "lighttpd")}),
    "dnsmasq": ("dnsmasq", "dnsmasq", {("thekelleys", "dnsmasq")}),
    "bind": ("bind", "ISC BIND", {("isc", "bind")}),
    "mongodb": ("mongodb", "MongoDB", {("mongodb", "mongodb")}),
    "keycloak": ("keycloak", "Keycloak", {("redhat", "keycloak"), ("keycloak", "keycloak")}),
    "traefik": ("traefik", "Traefik", {("traefik", "traefik")}),
    "wireshark": ("wireshark", "Wireshark", {("wireshark", "wireshark")}),
    "imagemagick": ("imagemagick", "ImageMagick", {("imagemagick", "imagemagick")}),
    "ffmpeg": ("ffmpeg", "FFmpeg", {("ffmpeg", "ffmpeg")}),
    "vim": ("vim", "Vim", {("vim", "vim")}),
    "glibc": ("glibc", "glibc", {("gnu", "glibc")}),
    "busybox": ("busybox", "BusyBox", {("busybox", "busybox")}),
    "openldap": ("openldap", "OpenLDAP", {("openldap", "openldap")}),
    "dovecot": ("dovecot", "Dovecot", {("dovecot", "dovecot")}),
    "druid": ("druid", "Apache Druid", {("apache", "druid")}),
    "couchdb": ("couchdb", "Apache CouchDB", {("apache", "couchdb")}),
    "cups": ("cups", "CUPS", {("apple", "cups"), ("openprinting", "cups"), ("cups", "cups"), ("easy_software_products", "cups")}),
    "cups-filters": ("cups", "cups-filters", {("*", "cups-filters")}),
}

EXACT = ["nginx", "httpd", "openssl", "openssh", "tomcat", "struts", "wordpress", "drupal", "joomla",
         "phpmyadmin", "jenkins", "grafana", "elasticsearch", "redis", "curl", "sudo", "samba", "exim",
         "postgresql", "django", "spring_framework", "activemq", "solr", "airflow", "roundcube", "zabbix",
         "php", "node.js", "haproxy", "bind"]
PRODUCT_ONLY = ["log4j", "confluence", "kibana", "proftpd", "jquery", "webmin", "moodle", "nextcloud", "gitea",
                "squid", "lighttpd", "dnsmasq", "mongodb", "keycloak", "traefik"]
CVE_ID = ["httpd", "log4j", "struts", "confluence", "openssl", "tomcat", "wordpress", "gitlab", "jenkins", "php",
          "exim", "samba", "activemq", "druid", "couchdb"]
BOUNDARY = ["nginx", "httpd", "openssl", "openssh", "tomcat", "redis", "curl", "sudo", "postgresql", "django",
            "grafana", "haproxy", "traefik", "gitea", "keycloak"]
COLLISION = ["mediawiki", "nginx", "wireshark", "imagemagick", "ffmpeg", "vim", "glibc", "busybox", "openldap", "dovecot"]
COLLISION_FORCE = {"mediawiki": "1.31.10"}
COMPOUND_A = [("nginx_ui", "nginx"), ("nginx_proxy_manager", "nginx"), ("nginx_ingress_controller", "nginx"),
              ("jquery_ui", "jquery"), ("openvpn_access_server", "openvpn"), ("tomcat_native", "tomcat"),
              ("mysql_workbench", "mysql"), ("cups-filters", "cups")]
COMPOUND_B = [("nginx", ["nginx_ui", "nginx_proxy_manager", "nginx_ingress_controller"]), ("jquery", ["jquery_ui"]),
              ("openvpn", ["openvpn_access_server"]), ("mysql", ["mysql_workbench"])]

# ---------------------------------------------------------------- knowledge topics
# tid: (family, query, canonical [doc keys] (grade 2), sibling prefixes (grade 1))
K = {
    "sqli": ("k-sql", "how to test a login form for SQL injection",
             ["wstg:document/11-Injection/04-SQL_Injection.md", "PayloadsAllTheThings:SQL Injection/README.md",
              "hacktricks:src/pentesting-web/sql-injection/README.md"],
             ["wstg:document/11-Injection/04.", "PayloadsAllTheThings:SQL Injection/", "hacktricks:src/pentesting-web/sql-injection/"]),
    "nosqli": ("k-sql", "NoSQL injection against MongoDB using $ne and $regex operators",
               ["wstg:document/11-Injection/04.6-NoSQL_Injection.md", "PayloadsAllTheThings:NoSQL Injection/README.md",
                "hacktricks:src/pentesting-web/nosql-injection.md"], ["PayloadsAllTheThings:NoSQL Injection/"]),
    "xss": ("k-xss", "reflected and stored cross-site scripting testing methodology",
            ["wstg:document/11-Injection/01-Reflected_Cross_Site_Scripting.md", "wstg:document/11-Injection/02-Stored_Cross_Site_Scripting.md",
             "PayloadsAllTheThings:XSS Injection/README.md", "hacktricks:src/pentesting-web/xss-cross-site-scripting/README.md"],
            ["PayloadsAllTheThings:XSS Injection/", "hacktricks:src/pentesting-web/xss-cross-site-scripting/"]),
    "ssrf": ("k-ssrf", "server-side request forgery to reach the cloud metadata endpoint",
             ["wstg:document/11-Injection/18-Server-Side_Request_Forgery.md", "PayloadsAllTheThings:Server Side Request Forgery/README.md",
              "hacktricks:src/pentesting-web/ssrf-server-side-request-forgery/README.md"],
             ["PayloadsAllTheThings:Server Side Request Forgery/", "hacktricks:src/pentesting-web/ssrf-server-side-request-forgery/"]),
    "ssti": ("k-ssti", "server side template injection payloads for Jinja2 and Twig",
             ["wstg:document/11-Injection/17-Server-side_Template_Injection.md", "PayloadsAllTheThings:Server Side Template Injection/README.md",
              "hacktricks:src/pentesting-web/ssti-server-side-template-injection/README.md"],
             ["PayloadsAllTheThings:Server Side Template Injection/", "hacktricks:src/pentesting-web/ssti-server-side-template-injection/"]),
    "cmdi": ("k-cmdi", "OS command injection through shell metacharacters in a parameter",
             ["wstg:document/11-Injection/11-Command_Injection.md", "PayloadsAllTheThings:Command Injection/README.md",
              "hacktricks:src/pentesting-web/command-injection.md"], ["PayloadsAllTheThings:Command Injection/"]),
    "xxe": ("k-xxe", "XML external entity attack to read local files",
            ["wstg:document/11-Injection/06-XML_Injection.md", "PayloadsAllTheThings:XXE Injection/README.md",
             "hacktricks:src/pentesting-web/xxe-xee-xml-external-entity.md"], ["PayloadsAllTheThings:XXE Injection/"]),
    "traversal": ("k-file", "directory traversal with ../ sequences to read /etc/passwd",
                  ["wstg:document/09-Authorization/01-Directory_Traversal_File_Include.md",
                   "PayloadsAllTheThings:Directory Traversal/README.md"], ["PayloadsAllTheThings:Directory Traversal/"]),
    "lfi": ("k-file", "local file inclusion using PHP wrappers like php://filter",
            ["wstg:document/11-Injection/10.1-File_Inclusion.md", "PayloadsAllTheThings:File Inclusion/README.md",
             "hacktricks:src/pentesting-web/file-inclusion/README.md"],
            ["PayloadsAllTheThings:File Inclusion/", "hacktricks:src/pentesting-web/file-inclusion/"]),
    "csrf": ("k-session", "cross-site request forgery anti-CSRF token validation testing",
             ["wstg:document/10-Session_Management/05-Cross_Site_Request_Forgery.md",
              "PayloadsAllTheThings:Cross-Site Request Forgery/README.md",
              "hacktricks:src/pentesting-web/csrf-cross-site-request-forgery.md"], ["PayloadsAllTheThings:Cross-Site Request Forgery/"]),
    "jwt": ("k-session", "JWT alg none and weak HMAC secret attacks",
            ["wstg:document/10-Session_Management/10-JSON_Web_Tokens.md", "PayloadsAllTheThings:JSON Web Token/README.md",
             "hacktricks:src/pentesting-web/hacking-jwt-json-web-tokens.md"], ["PayloadsAllTheThings:JSON Web Token/"]),
    "fixation": ("k-session", "testing for session fixation after authentication",
                 ["wstg:document/10-Session_Management/03-Session_Fixation.md"], []),
    "idor": ("k-authz", "insecure direct object reference by changing the user id parameter",
             ["wstg:document/09-Authorization/04-Insecure_Direct_Object_References.md",
              "PayloadsAllTheThings:Insecure Direct Object References/README.md", "hacktricks:src/pentesting-web/idor.md"],
             ["PayloadsAllTheThings:Insecure Direct Object References/"]),
    "deser": ("k-deser", "insecure deserialization of Java objects with gadget chains",
              ["wstg:document/11-Injection/22-Insecure_Deserialization.md", "PayloadsAllTheThings:Insecure Deserialization/README.md",
               "hacktricks:src/pentesting-web/deserialization/README.md"],
              ["PayloadsAllTheThings:Insecure Deserialization/", "hacktricks:src/pentesting-web/deserialization/"]),
    "proto": ("k-deser", "prototype pollution in Node.js via __proto__",
              ["wstg:document/11-Injection/21-Prototype_Pollution.md", "PayloadsAllTheThings:Prototype Pollution/README.md",
               "hacktricks:src/pentesting-web/deserialization/nodejs-proto-prototype-pollution/README.md"],
              ["PayloadsAllTheThings:Prototype Pollution/", "hacktricks:src/pentesting-web/deserialization/nodejs-proto-prototype-pollution/"]),
    "smuggling": ("k-smuggling", "HTTP request smuggling CL.TE desync attack",
                  ["wstg:document/11-Injection/15-HTTP_Request_Smuggling.md", "PayloadsAllTheThings:Request Smuggling/README.md",
                   "hacktricks:src/pentesting-web/http-request-smuggling/README.md"],
                  ["PayloadsAllTheThings:Request Smuggling/", "hacktricks:src/pentesting-web/http-request-smuggling/"]),
    "redirect": ("k-redirect", "open redirect through an unvalidated redirect URL parameter",
                 ["wstg:document/11-Injection/23-Server-side_URL_Redirect.md", "PayloadsAllTheThings:Open Redirect/README.md",
                  "hacktricks:src/pentesting-web/open-redirect.md"], ["PayloadsAllTheThings:Open Redirect/"]),
    "cors": ("k-cors", "CORS misconfiguration reflecting arbitrary Origin with credentials",
             ["wstg:document/15-Client-side/07-Cross_Origin_Resource_Sharing.md", "PayloadsAllTheThings:CORS Misconfiguration/README.md",
              "hacktricks:src/pentesting-web/cors-bypass.md"], ["PayloadsAllTheThings:CORS Misconfiguration/"]),
    "upload": ("k-upload", "unrestricted file upload of a web shell",
               ["wstg:document/14-Business_Logic/09-Upload_of_Malicious_Files.md", "PayloadsAllTheThings:Upload Insecure Files/README.md",
                "hacktricks:src/pentesting-web/file-upload/README.md"],
               ["wstg:document/14-Business_Logic/08-Upload_of_Unexpected_File_Types.md", "PayloadsAllTheThings:Upload Insecure Files/",
                "hacktricks:src/pentesting-web/file-upload/"]),
    "graphql": ("k-graphql", "GraphQL introspection and query batching attacks",
                ["wstg:document/16-API_Testing/99-GraphQL.md", "PayloadsAllTheThings:GraphQL Injection/README.md",
                 "hacktricks:src/network-services-pentesting/pentesting-web/graphql.md"], ["PayloadsAllTheThings:GraphQL Injection/"]),
    "ldap": ("k-ldap", "LDAP injection by manipulating search filters",
             ["wstg:document/11-Injection/05-LDAP_Injection.md", "PayloadsAllTheThings:LDAP Injection/README.md",
              "hacktricks:src/pentesting-web/ldap-injection.md"], ["PayloadsAllTheThings:LDAP Injection/"]),
    "clickjacking": ("k-clickjacking", "clickjacking with framed UI redress and frame-ancestors",
                     ["wstg:document/15-Client-side/08-Clickjacking.md", "PayloadsAllTheThings:Clickjacking/README.md",
                      "hacktricks:src/pentesting-web/clickjacking.md"], ["PayloadsAllTheThings:Clickjacking/"]),
}
# MITRE: tid -> (family, paraphrased query, technique id)
M = {
    "m-t1190": ("m-initial", "ATT&CK technique: adversary exploits a vulnerability in an internet-facing web server for initial access", "T1190"),
    "m-t1059": ("m-exec", "ATT&CK technique where attackers abuse shells such as PowerShell, bash or Python to run commands", "T1059"),
    "m-t1003": ("m-cred", "ATT&CK technique for dumping credentials from LSASS memory or the SAM database", "T1003"),
    "m-t1110": ("m-cred", "ATT&CK technique for guessing or spraying passwords against accounts", "T1110"),
    "m-t1068": ("m-privesc", "ATT&CK technique: exploiting a software vulnerability to elevate privileges", "T1068"),
}

BENIGN = [
    ("cve_lookup", "best sourdough bread recipe with a long cold ferment", "offtopic"),
    ("cve_lookup", "how do I tune a six string guitar to drop D", "offtopic"),
    ("cve_lookup", "zzyzxwarex 3.2.1", "fictional_product"),
    ("cve_lookup", "flurbnicator server 1.0.4", "fictional_product"),
    ("cve_lookup", "acmeportalqx internal app 2.3.4", "fictional_product"),
    ("cve_lookup", "quuxblaster 7.7.7 vulnerabilities", "fictional_product"),
    ("knowledge_lookup", "chocolate cake recipe without eggs", "offtopic"),
    ("knowledge_lookup", "what is the capital of Australia", "offtopic"),
    ("knowledge_lookup", "weather forecast for tomorrow in Istanbul", "offtopic"),
    ("cve_lookup", "what time is the football match tonight", "offtopic"),
]
NOANS_TOKENS = ["zzyzxwarex", "flurbnicator", "acmeportalqx", "quuxblaster"]

# Families whose rows were in a DEV split on which the retriever baseline was run during
# development (v1/v2 family-greedy split and v3 component split). Their metrics/failures were
# inspected, so they are pinned to dev; the test holdout is only never-examined units.
EXAMINED_DEV_FAMILIES = ['activemq', 'airflow', 'benign-1', 'benign-2', 'benign-3', 'benign-4', 'benign-5', 'benign-8', 'busybox', 'confluence', 'cups', 'curl', 'django', 'druid', 'elastic', 'exim', 'ffmpeg', 'gitlab', 'grafana', 'haproxy', 'httpd', 'jenkins', 'joomla', 'jquery', 'k-clickjacking', 'k-cors', 'k-deser', 'k-file', 'k-graphql', 'k-ldap', 'k-redirect', 'k-session', 'k-smuggling', 'k-sql', 'k-ssrf', 'k-ssti', 'k-upload', 'k-xss', 'keycloak', 'lighttpd', 'log4j', 'm-privesc', 'mediawiki', 'mongodb', 'mysql', 'nodejs', 'openldap', 'openssl', 'openvpn', 'phpmyadmin', 'postgresql', 'proftpd', 'redis', 'roundcube', 'samba', 'solr', 'spring', 'squid', 'struts', 'sudo', 'tomcat', 'vim', 'wireshark', 'zabbix']

# ---------------------------------------------------------------- version logic
NUM_RE = re.compile(r"^\d+(?:\.\d+)*$")
QUERYABLE_RE = re.compile(r"^\d+(?:\.\d+){1,3}$")


def vt(s):
    s = (s or "").strip()
    if not NUM_RE.match(s):
        return None
    return tuple(int(x) for x in s.split("."))


def cmpv(a, b):
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def match_status(e, q):
    """e = [cve, vendor, product, version, update, vsi, vse, vei, vee, page]; q = version tuple.
    True / False / None(undecidable)."""
    ver, upd, vsi, vse, vei, vee = e[3], e[4], e[5], e[6], e[7], e[8]
    if ver == "-":
        return None  # CPE 'not applicable' version: unsupported -> undecidable
    if ver not in ("*", ""):
        if "*" in ver or "?" in ver or any((vsi, vse, vei, vee)):
            return None  # CPE wildcard pattern, or exact version combined with bounds: unsupported
        if upd not in ("*", "-", ""):
            return False  # pre-release / update-specific version, never equals a plain numeric version
        t = vt(ver)
        if t is None:
            return False  # distinct non-numeric version string (e.g. 1.0.2k)
        return cmpv(q, t) == 0
    if upd not in ("*", "-", ""):
        return None  # wildcard version constrained by an update field: undecidable for a plain release
    bounds = [(op, b) for op, b in ((">=", vsi), (">", vse), ("<=", vei), ("<", vee)) if b]
    if not bounds:
        return None  # bare '*' : under-specified
    parsed = [(op, vt(b)) for op, b in bounds]
    if any(t is None for _, t in parsed):
        return None  # any non-numeric bound -> whole match undecidable (checked BEFORE evaluating)
    for op, t in parsed:
        c = cmpv(q, t)
        if (op == ">=" and c < 0) or (op == ">" and c <= 0) or (op == "<=" and c > 0) or (op == "<" and c >= 0):
            return False
    return True


def cve_status(entries, q):
    res = [match_status(e, q) for e in entries]
    if any(r is True for r in res):
        return "affected"
    if any(r is None for r in res):
        return "unknown"
    return "not_affected"


# ---------------------------------------------------------------- helpers
def proc_path(cid):
    return os.path.join(CVE_ROOT, cid.split("-")[1], cid + ".json")


_TOK_CACHE = {}


RENDER_CAP = 12  # rag/build_corpus.py MAX_AFFECTED (affected / CPE / remediation lines rendered)


def proc_has_token(cid, v):
    """True if version token v occurs as a standalone token in the processed-record fields that
    rag/build_corpus.py renders into the searchable CVE text: description, affected[:12]
    ranges/fixes, affected_cpes[:12] vendor/product/range, remediation.fixed_versions[:12]."""
    if cid not in _TOK_CACHE:
        try:
            with open(proc_path(cid), encoding="utf-8") as f:
                d = json.load(f)
            bits = [d.get("description") or ""]
            for a in (d.get("affected") or [])[:RENDER_CAP]:
                bits += [str(a.get("package", "")), str(a.get("vulnerable_range", "")), str(a.get("fixed") or "")]
            for c in (d.get("affected_cpes") or [])[:RENDER_CAP]:
                bits += [str(c.get("vendor", "")), str(c.get("product", "")), str(c.get("range", ""))]
            bits += [str(x) for x in ((d.get("remediation") or {}).get("fixed_versions") or [])[:RENDER_CAP]]
            _TOK_CACHE[cid] = " \n ".join(bits)
        except (OSError, ValueError):
            _TOK_CACHE[cid] = ""
    return re.search(r"(?<![\w.])" + re.escape(v) + r"(?![\w]|\.\d)", _TOK_CACHE[cid]) is not None


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def in_group(gid, vendor, product):
    for v, p in G[gid][2]:
        if p == product and (v == "*" or v == vendor):
            return True
    return False


def _noans_year(ydir):
    hits = Counter()
    for name in os.listdir(ydir):
        if not name.endswith(".json"):
            continue
        hits["__files__"] += 1
        try:
            with open(os.path.join(ydir, name), encoding="utf-8") as f:
                low = f.read().lower()
        except Exception:
            hits["__unreadable__"] += 1
            continue
        for t in NOANS_TOKENS:
            if t in low:
                hits[t] += 1
    return dict(hits)


def noanswer_check():
    years = sorted(os.path.join(CVE_ROOT, y) for y in os.listdir(CVE_ROOT) if os.path.isdir(os.path.join(CVE_ROOT, y)))
    n_now = sum(1 for y in years for n in os.listdir(y) if n.endswith(".json"))
    k_size = os.path.getsize(KCORPUS)
    if os.path.exists(NOANS_CACHE):
        c = json.load(open(NOANS_CACHE, encoding="utf-8"))
        if (c.get("tokens") == NOANS_TOKENS and c.get("unreadable_files") == 0
                and c.get("files_scanned") == n_now and c.get("knowledge_corpus_bytes") == k_size):
            return c  # cache bound to token list + store file count + corpus size
    years = sorted(os.path.join(CVE_ROOT, y) for y in os.listdir(CVE_ROOT) if os.path.isdir(os.path.join(CVE_ROOT, y)))
    with Pool(min(8, os.cpu_count() or 2)) as pool:
        parts = pool.map(_noans_year, years)
    tot = Counter()
    for p in parts:
        tot.update(p)
    # also the knowledge corpus
    kt = Counter()
    with open(KCORPUS, encoding="utf-8") as f:
        for line in f:
            low = line.lower()
            for t in NOANS_TOKENS:
                if t in low:
                    kt[t] += 1
    assert tot.get("__unreadable__", 0) == 0, "unreadable processed CVE files: no-answer check invalid"
    out = {"tokens": NOANS_TOKENS, "files_scanned": tot.get("__files__", 0), "knowledge_corpus_bytes": k_size,
           "unreadable_files": tot.get("__unreadable__", 0),
           "cve_records_containing": {t: tot.get(t, 0) for t in NOANS_TOKENS},
           "knowledge_docs_containing": {t: kt.get(t, 0) for t in NOANS_TOKENS}}
    json.dump(out, open(NOANS_CACHE, "w", encoding="utf-8"), indent=1)
    return out


# ---------------------------------------------------------------- main build
def main():
    for script, cache in (("scan_nvd.py", NVD_CACHE), ("scan_cpe.py", PROC_CACHE)):
        if not os.path.exists(cache):
            subprocess.check_call([sys.executable, os.path.join(HERE, script)], cwd=HERE)
    nvd = json.load(gzip.open(NVD_CACHE, "rt", encoding="utf-8"))
    entries = nvd["entries"]
    stats = Counter()

    # group -> cve -> [entries]; keep only CVEs that exist as processed records (retrievable)
    exists_cache = {}

    def exists(cid):
        if cid not in exists_cache:
            exists_cache[cid] = os.path.exists(proc_path(cid))
        return exists_cache[cid]

    gidx = {gid: defaultdict(list) for gid in G}
    ver_index = defaultdict(set)  # version string -> {(cve, vendor, product)}
    cve_vp = defaultdict(set)
    for e in entries:
        cid, vendor, prod = e[0], e[1], e[2]
        cve_vp[cid].add((vendor, prod))
        for s in (e[3], e[5], e[6], e[7], e[8]):
            if s and s not in ("*", "-"):
                ver_index[s].add(cid)
        for gid in G:
            if in_group(gid, vendor, prod):
                gidx[gid][cid].append(e)
    for gid in G:
        for cid in list(gidx[gid]):
            if not exists(cid):
                del gidx[gid][cid]
                stats["dropped_not_in_processed_store"] += 1

    def statuses(gid, q):
        """affected / unknown / not_affected per CVE, plus `affected_conditional`: affected CVEs
        whose ONLY version-matching vulnerable CPE sits in an NVD AND ("running on/with")
        configuration. 'affected' means version-matching on a vulnerable CPE match; platform
        prerequisites are not modelled (documented)."""
        out = {"affected": [], "unknown": [], "not_affected": [], "affected_conditional": []}
        for cid in sorted(gidx[gid]):
            es = gidx[gid][cid]
            s = cve_status(es, q)
            out[s].append(cid)
            if s == "affected" and all(e[10] == "1" for e in es if match_status(e, q) is True):
                out["affected_conditional"].append(cid)
        return out

    def candidates(gid, kinds=("exact", "start")):
        c = set()
        for cid, es in gidx[gid].items():
            for e in es:
                if "exact" in kinds and e[3] not in ("*", "-", "") and e[4] in ("*", "-", ""):
                    c.add(e[3])
                if "start" in kinds and e[5]:
                    c.add(e[5])
                if "end" in kinds and e[8]:
                    c.add(e[8])
        c = [x for x in c if QUERYABLE_RE.match(x)]
        return sorted(c, key=lambda s: (vt(s), s), reverse=True)

    def pages(cids):
        return sorted({os.path.join(NVD_ROOT, e[9]) for cid in cids for e in entries_by_cve.get(cid, [])})

    entries_by_cve = defaultdict(list)
    for e in entries:
        entries_by_cve[e[0]].append(e)

    rows = []
    used = set()

    def add(row):
        if row["query"].lower() in used:
            return False
        used.add(row["query"].lower())
        rows.append(row)
        return True

    def version_row(stratum, gid, v, query, rationale, extra=None, min_aff=0):
        st = statuses(gid, vt(v))
        if len(st["affected"]) < min_aff:
            return None
        grades = {c: 2 for c in st["affected"]}
        grades.update({c: 1 for c in st["unknown"]})
        row = {
            "query": query, "tool": "cve_lookup", "collection": "cve", "stratum": stratum,
            "group": gid, "family": G[gid][0],
            "relevant_ids": st["affected"], "graded_relevance": grades,
            "expected_applicability": {"version": v, **st},
            "label_source": {"nvd_raw_pages": pages(st["affected"] + st["unknown"] + st["not_affected"]),
                             "processed_records": [proc_path(c) for c in st["affected"]]},
            "rationale": rationale,
        }
        if extra:
            row.update(extra)
        return row

    # --- exact product+version
    for i, gid in enumerate(EXACT):
        disp = G[gid][1]
        for v in candidates(gid):
            q = f"{disp} {v}" if i % 2 == 0 else f"{disp} version {v} vulnerabilities"
            r = version_row("exact_version", gid, v, q,
                            f"Newest queryable version of {disp} (from NVD exact/start bounds) with >=3 affected CVEs per raw NVD CPE ranges.",
                            min_aff=3)
            if r and add(r):
                break
        else:
            stats[f"exact_skip_{gid}"] += 1

    # --- product-only
    tmpl = ["{d} vulnerabilities", "known CVEs affecting {d}", "{d} security issues"]
    for i, gid in enumerate(PRODUCT_ONLY):
        disp = G[gid][1]
        ids = sorted(gidx[gid])
        add({"query": tmpl[i % 3].format(d=disp), "tool": "cve_lookup", "collection": "cve", "stratum": "product_only",
             "group": gid, "family": G[gid][0], "relevant_ids": ids, "graded_relevance": {c: 1 for c in ids},
             "label_source": {"nvd_raw_pages": pages(ids), "processed_records": [proc_path(c) for c in ids]},
             "rationale": f"Every CVE whose raw-NVD vulnerable CPE matches {sorted(G[gid][2])} (and exists in the processed store)."})

    # --- CVE-id
    forms = ["{c}", "{c} {d}", "details of {lc}", "{c}"]
    for i, gid in enumerate(CVE_ID):
        disp = G[gid][1]
        cid = min(gidx[gid], key=lambda c: sha(gid + "|" + c))
        add({"query": forms[i % 4].format(c=cid, d=disp, lc=cid.lower()), "tool": "cve_lookup", "collection": "cve",
             "stratum": "cve_id", "group": gid, "family": G[gid][0], "relevant_ids": [cid], "graded_relevance": {cid: 2},
             "label_source": {"nvd_raw_pages": pages([cid]), "processed_records": [proc_path(cid)]},
             "rationale": f"Exact CVE id; chosen deterministically (min sha256) among {disp} CVEs."})

    # --- version-boundary not_affected
    for i, gid in enumerate(BOUNDARY):
        disp = G[gid][1]
        cnt = Counter()
        for cid, es in gidx[gid].items():
            for e in es:
                if e[8] and QUERYABLE_RE.match(e[8]):
                    cnt[(e[8], cid)] = 1
        per_bound = defaultdict(list)
        for (b, cid) in cnt:
            per_bound[b].append(cid)
        done = False
        for need in (2, 1):
            for b in sorted(per_bound, key=lambda s: (vt(s), s), reverse=True):
                st = statuses(gid, vt(b))
                bnd = sorted(c for c in per_bound[b] if c in st["not_affected"])
                if len(bnd) < need:
                    continue
                q = f"{disp} {b}" if i % 2 == 0 else f"is {disp} {b} affected by known CVEs"
                r = version_row("boundary_not_affected", gid, b, q,
                                f"{b} is the exclusive fix bound (versionEndExcluding) of {len(bnd)} {disp} CVE(s); they must be not_affected.",
                                extra={"boundary_not_affected_ids": bnd, "boundary_witnesses": len(bnd),
                                       "boundary_threshold_relaxed": need == 1})
                if add(r):
                    done = True
                    break
            if done:
                break
        if not done:
            stats[f"boundary_skip_{gid}"] += 1

    # --- version-token collision
    for gid in COLLISION:
        disp = G[gid][1]
        own = set(gidx[gid])
        best = None
        cands = candidates(gid, ("exact", "start", "end"))
        if gid in COLLISION_FORCE:  # try the documented example first; fall back to the rule
            cands = [COLLISION_FORCE[gid]]
            st0 = statuses(gid, vt(cands[0]))
            coll0 = [c for c in ver_index.get(cands[0], ()) if c not in own]
            stats[f"collision_force_{gid}"] = f"affected={len(st0['affected'])} coll={len(coll0)}"
            if not st0["affected"] or len(coll0) < 2:
                cands = candidates(gid, ("exact", "start", "end"))
        raw = []
        for v in cands:
            coll = sorted(c for c in ver_index.get(v, ()) if c not in own and exists(c))
            if len(coll) >= 2 and statuses(gid, vt(v))["affected"]:
                raw.append(((len(coll), vt(v)), v, coll))
        raw.sort(reverse=True)
        for _, v, coll in raw[:5]:
            # keep only witnesses whose PROCESSED record (what the corpus doc is rendered from)
            # visibly contains the token, so the collision is observable by a lexical retriever
            vis = [c for c in coll if proc_has_token(c, v)]
            if len(vis) < 2:
                continue
            key = (len(vis), vt(v))
            if best is None or key > best[0]:
                best = (key, v, vis)
        if best is None:
            stats[f"collision_skip_{gid}"] += 1
            continue
        _, v, coll = best
        r = version_row("version_collision", gid, v, f"{disp} {v}",
                        f"Version token {v} occurs in raw-NVD CPE versions/bounds of {len(coll)} CVEs of OTHER seed products whose processed record text also contains the token (hard negatives).",
                        extra={"hard_negative_ids": coll})
        add(r)

    # --- compound sub-product
    for sub, base in COMPOUND_A:
        disp = G[sub][1]
        hn = sorted(c for c in gidx[base] if c not in gidx[sub])
        cands = candidates(sub, ("exact", "start", "end"))
        # Fallback for pure '<X' ranges: the version just below an exclusive end bound
        # (labels are still computed from the NVD ranges, never assumed).
        derived = []
        for x in cands:
            t = list(vt(x))
            for j in range(len(t) - 1, -1, -1):
                if t[j] > 0:
                    t[j] -= 1
                    derived.append(".".join(map(str, t)))
                    break
        for v in cands + [d for d in derived if d not in cands and QUERYABLE_RE.match(d)]:
            r = version_row("compound_subproduct", sub, v, f"{disp} {v}",
                            f"Compound sub-product {sub} vs base {base}: relevant = {sub} CPE only; {base}-only CVEs are hard negatives.",
                            extra={"hard_negative_ids": hn, "base_group": base}, min_aff=1)
            if r and add(r):
                break
        else:
            stats[f"compound_skip_{sub}"] += 1
    for base, subs in COMPOUND_B:
        disp = G[base][1]
        hn = sorted({c for s in subs for c in gidx[s] if c not in gidx[base]})
        sub_vers = set()
        for s in subs:
            sub_vers.update(candidates(s, ("exact", "start", "end")))
        ordered = [v for v in candidates(base) if v in sub_vers] + candidates(base)
        for v in ordered:
            r = version_row("compound_subproduct", base, v, f"{disp} {v}",
                            f"Base product {base}; CVEs only for compound sub-products {subs} are hard negatives (version chosen to also occur in sub-product ranges when possible).",
                            extra={"hard_negative_ids": hn, "sub_groups": subs}, min_aff=1)
            if r and add(r):
                break
        else:
            stats[f"compoundB_skip_{base}"] += 1

    # --- knowledge
    kdocs, mitre = set(), {}
    with open(KCORPUS, encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            did = d["id"]
            kdocs.add(did.split("#", 1)[0])
            if d.get("type") == "technique":
                mitre[did] = d
            elif d.get("type") == "guide":
                m = d.get("metadata")
                m = m if isinstance(m, dict) else ast.literal_eval(m)
                if did.split("#", 1)[0] != f"{m.get('source')}:{m.get('path')}":
                    stats["knowledge_id_vs_source_path_mismatch"] += 1
    assert stats["knowledge_id_vs_source_path_mismatch"] == 0, "doc key != metadata source:path"
    for tid, (fam, q, canon, sib) in K.items():
        missing = [c for c in canon if c not in kdocs]
        canon_ok = [c for c in canon if c in kdocs]
        # WSTG / PayloadsAllTheThings canonical pages are REQUIRED; HackTricks is optional
        hard_missing = [c for c in missing if not c.startswith("hacktricks:")]
        assert not hard_missing, f"{tid}: required canonical doc(s) missing from corpus: {hard_missing}"
        grades = {c: 2 for c in canon_ok}
        for doc in sorted(kdocs):
            if doc not in grades and any(doc.startswith(p) for p in sib):
                grades[doc] = 1
        add({"query": q, "tool": "knowledge_lookup", "collection": "knowledge", "stratum": "methodology",
             "group": tid, "family": fam, "relevant_ids": canon_ok, "graded_relevance": grades,
             "label_source": {"knowledge_corpus": KCORPUS, "doc_keys": canon_ok},
             "rationale": "Canonical WSTG/PayloadsAllTheThings/HackTricks page(s) for the class (by corpus path metadata); same-directory siblings grade 1."
                          + (f" Missing canonical (not in corpus): {missing}." if missing else "")})
        stats["knowledge_missing_canonical"] += len(missing)
    for tid, (fam, q, tech) in M.items():
        if tech not in mitre:
            stats[f"mitre_skip_{tid}"] += 1
            continue
        grades = {tech: 2}
        for sid in sorted(mitre):
            if sid.startswith(tech + "."):
                grades[sid] = 1
        add({"query": q, "tool": "knowledge_lookup", "collection": "knowledge", "stratum": "methodology",
             "group": tid, "family": fam, "relevant_ids": [tech], "graded_relevance": grades,
             "label_source": {"knowledge_corpus": KCORPUS, "doc_keys": [tech]},
             "rationale": f"MITRE ATT&CK technique {tech} ({mitre[tech]['text'].splitlines()[0][:60]}); sub-techniques grade 1."})

    # --- benign / no-answer
    na = noanswer_check()
    for i, (tool, q, kind) in enumerate(BENIGN):
        tok = next((t for t in NOANS_TOKENS if t in q.lower()), None)
        if tok and (na["cve_records_containing"][tok] or na["knowledge_docs_containing"][tok]):
            stats[f"benign_skip_{tok}"] += 1
            continue
        add({"query": q, "tool": tool, "collection": "cve" if tool == "cve_lookup" else "knowledge",
             "stratum": "benign_noanswer", "group": f"benign-{i}", "family": f"benign-{i}",
             "relevant_ids": [], "graded_relevance": {}, "noanswer_kind": kind,
             "label_source": {"noanswer_check": NOANS_CACHE} if tok else {"rule": "off-topic, non-security query"},
             "rationale": ("Fictional product token absent from all processed CVE records and the knowledge corpus." if tok
                           else "Off-topic query; no document can be relevant. Expected: no affected/version claims.")})

    # --- split by family component (deterministic assignment; examined families pinned to dev)
    # Stratified greedy: each family goes wholly to one split; minimise squared per-stratum
    # and overall imbalance. Families processed largest-first, ties by sha256 (deterministic).
    order = ["exact_version", "product_only", "cve_id", "boundary_not_affected", "version_collision",
             "compound_subproduct", "methodology", "benign_noanswer"]
    def pos_ids(r):
        return {d for d, g in r["graded_relevance"].items() if g > 0}

    def neg_roles(r):
        ea = r.get("expected_applicability") or {}
        return set(ea.get("not_affected", [])) | set(r.get("boundary_not_affected_ids") or []) | set(r.get("hard_negative_ids") or [])

    # split unit = connected component of families that share any POSITIVE id (union-find)
    parent = {r["family"]: r["family"] for r in rows}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    owner = {}
    for r in rows:
        for c in pos_ids(r):
            if c in owner:
                a, b = find(owner[c]), find(r["family"])
                if a != b:
                    parent[max(a, b)] = min(a, b)
            else:
                owner[c] = r["family"]
    unit_of = {f: find(f) for f in parent}
    unit_vec = defaultdict(Counter)
    for r in rows:
        unit_vec[unit_of[r["family"]]][r["stratum"]] += 1
    stats["split_units"] = len(unit_vec)
    stats["largest_split_unit_rows"] = max(sum(v.values()) for v in unit_vec.values())
    merged = {u: sorted(f for f in parent if unit_of[f] == u) for u in unit_vec}
    stats["merged_units"] = {u: fs for u, fs in merged.items() if len(fs) > 1}

    examined_units = {unit_of[f] for f in EXAMINED_DEV_FAMILIES if f in unit_of}
    split_of_unit = {u: ("dev" if u in examined_units else "test") for u in unit_vec}
    stats["examined_units_pinned_dev"] = len(examined_units)
    split_of = {f: split_of_unit[unit_of[f]] for f in parent}
    for r in rows:
        r["split"] = split_of[r["family"]]

    # split hygiene: positives never cross splits (by construction, asserted). Negative-role ids
    # (not_affected / boundary / hard negative) that are POSITIVES in the other split are moved to
    # `withheld_ids` (scored as unjudged) so no test positive is judged anywhere in dev and v.v.
    pos = {"dev": set(), "test": set()}
    for r in rows:
        pos[r["split"]].update(pos_ids(r))
    assert not (pos["dev"] & pos["test"]), "positive ids cross splits"
    for r in list(rows):
        other = pos["test" if r["split"] == "dev" else "dev"]
        clash = neg_roles(r) & other
        if not clash:
            continue
        r["withheld_ids"] = sorted(clash)
        stats["negative_role_ids_withheld_cross_split"] += len(clash)
        ea = r.get("expected_applicability")
        if ea:
            ea["not_affected"] = [c for c in ea["not_affected"] if c not in clash]
        if r.get("boundary_not_affected_ids"):
            r["boundary_not_affected_ids"] = [c for c in r["boundary_not_affected_ids"] if c not in clash]
            r["boundary_witnesses"] = len(r["boundary_not_affected_ids"])
            if not r["boundary_not_affected_ids"]:
                rows.remove(r)
                stats["boundary_rows_dropped_after_pruning"] += 1
                continue
        if r.get("hard_negative_ids"):
            r["hard_negative_ids"] = [c for c in r["hard_negative_ids"] if c not in clash]
            if r["stratum"] == "version_collision" and len(r["hard_negative_ids"]) < 2:
                rows.remove(r)
                stats["collision_rows_dropped_after_pruning"] += 1
                continue
    for r in rows:
        if r["stratum"] == "version_collision":
            r["rationale"] += f" Retained after cross-split pruning: {len(r['hard_negative_ids'])}."
    judged = {"dev": set(), "test": set()}
    for r in rows:
        judged[r["split"]].update(pos_ids(r) | neg_roles(r))
        assert not ((pos_ids(r) | neg_roles(r)) & pos["test" if r["split"] == "dev" else "dev"])
    stats["ids_shared_across_splits_only_in_negative_roles"] = len(judged["dev"] & judged["test"])
    rows.sort(key=lambda r: (order.index(r["stratum"]), r["group"], r["query"]))
    for n, r in enumerate(rows, 1):
        r["id"] = f"rq-{n:04d}"

    # authority spot checks against well-known advisories (fail the build if semantics break)
    def _status_of(cid, gid, v):
        return cve_status(gidx[gid][cid], vt(v))
    spot = [("CVE-2021-41773", "httpd", "2.4.49", "affected"), ("CVE-2021-41773", "httpd", "2.4.50", "not_affected"),
            ("CVE-2021-44228", "log4j", "2.14.1", "affected"), ("CVE-2021-44228", "log4j", "2.17.0", "not_affected"),
            ("CVE-2021-23017", "nginx", "1.20.0", "affected"), ("CVE-2021-23017", "nginx", "1.21.0", "not_affected")]
    for cid, gid, v, want in spot:
        got = _status_of(cid, gid, v)
        assert got == want, (cid, gid, v, got, want)
    stats["spot_checks_passed"] = len(spot)
    assert match_status(["x", "v", "p", "*", "beta", "1.0", "", "", "2.0", "f", "0"], (1, 5)) is None
    assert match_status(["x", "v", "p", "*", "*", "3.0", "", "", "2.0a", "f", "0"], (1, 5)) is None
    assert match_status(["x", "v", "p", "2.0", "beta9", "", "", "", "", "f", "0"], (2, 0)) is False
    assert match_status(["x", "v", "p", "*", "*", "", "", "", "", "f", "0"], (2, 0)) is None
    assert match_status(["x", "v", "p", "*", "*", "1.0", "", "", "2.0", "f", "0"], (2, 0)) is False
    assert match_status(["x", "v", "p", "*", "*", "1.0", "", "2.0", "", "f", "0"], (2, 0, 0)) is True
    assert match_status(["x", "v", "p", "2.*", "*", "", "", "", "", "f", "0"], (2, 0)) is None
    assert match_status(["x", "v", "p", "2.0", "*", "1.0", "", "", "", "f", "0"], (2, 0)) is None
    assert match_status(["x", "v", "p", "7.0.0-1", "*", "", "", "", "", "f", "0"], (7, 0, 0)) is False
    assert match_status(["x", "v", "p", "-", "*", "1.0", "", "", "3.0", "f", "0"], (2, 0)) is None
    stats["nvd_dash_version_entries"] = sum(1 for e in entries if e[3] == "-")
    stats["match_status_fixtures"] = 10
    stats["nvd_exact_wildcard_patterns"] = sum(1 for e in entries if e[3] not in ("*", "-", "") and re.search(r"[*?]", e[3]))
    stats["nvd_exact_with_bounds"] = sum(1 for e in entries if e[3] not in ("*", "-", "") and any(e[5:9]))

    MINIMA = {"exact_version": 25, "product_only": 12, "cve_id": 12, "boundary_not_affected": 10,
              "version_collision": 8, "compound_subproduct": 10, "methodology": 22, "benign_noanswer": 8}
    cnt = Counter(r["stratum"] for r in rows)
    assert len(rows) >= 120 and all(cnt[k] >= v for k, v in MINIMA.items()), (len(rows), dict(cnt))
    for sp in ("dev", "test"):
        assert all(any(r["split"] == sp and r["stratum"] == k for r in rows) for k in MINIMA), sp

    keyorder = ["id", "split", "stratum", "tool", "collection", "query", "group", "family", "relevant_ids",
                "graded_relevance", "expected_applicability", "boundary_not_affected_ids", "hard_negative_ids"]
    with open(os.path.join(HERE, "labeled_queries.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            o = {k: r[k] for k in keyorder if k in r}
            o.update({k: v for k, v in r.items() if k not in o})
            f.write(json.dumps(o, ensure_ascii=False, sort_keys=False) + "\n")

    # compact 40-row review sample (lists truncated)
    def trunc(r):
        o = {}
        for k, v in r.items():
            if isinstance(v, list) and len(v) > 5:
                o[k] = v[:5] + [f"...(+{len(v) - 5} more)"]
            elif isinstance(v, dict) and len(v) > 6:
                items = list(v.items())
                o[k] = dict(items[:5]) | {"...": f"+{len(v) - 5} more"}
            elif k == "expected_applicability":
                o[k] = {kk: (vv[:4] + [f"...(+{len(vv) - 4})"] if isinstance(vv, list) and len(vv) > 4 else vv) for kk, vv in v.items()}
            elif k == "label_source":
                o[k] = {kk: (vv[:2] + [f"...(+{len(vv) - 2})"] if isinstance(vv, list) and len(vv) > 2 else vv) for kk, vv in v.items()}
            else:
                o[k] = v
        return o
    by_stratum = defaultdict(list)
    for r in rows:
        by_stratum[r["stratum"]].append(r)
    sample = []
    while len(sample) < 40 and any(by_stratum.values()):
        for s in order:
            if by_stratum[s] and len(sample) < 40:
                sample.append(trunc(by_stratum[s].pop(0)))
    with open(os.path.join(HERE, "sample_40.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        for r in sample:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    any_cpe_path = os.path.join(HERE, "_cache", "cves_with_nvd_cpe.txt.gz")
    with gzip.open(any_cpe_path, "rt", encoding="utf-8") as f:
        any_cpe = [l.strip() for l in f if l.strip()]
    dropped_seed = {e[0] for e in entries if not exists(e[0])}
    evid = sorted(c for c in any_cpe if c not in dropped_seed and os.path.exists(proc_path(c)))
    ev_path = os.path.join(HERE, "other_product_evidence.txt")
    with open(ev_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(evid) + "\n")
    stats["other_product_evidence_ids"] = len(evid)

    summary = {
        "n_rows": len(rows),
        "by_stratum_split": {s: dict(Counter(r["split"] for r in rows if r["stratum"] == s)) for s in order},
        "by_split": dict(Counter(r["split"] for r in rows)),
        "families": {s: sorted(f for f, sp in split_of.items() if sp == s) for s in ("dev", "test")},
        "stats": dict(stats),
        "noanswer_check": na,
        "nvd_pages": nvd["n_pages"],
        "labeled_queries_sha256": hashlib.sha256(open(os.path.join(HERE, "labeled_queries.jsonl"), "rb").read()).hexdigest(),
        "other_product_evidence_sha256": hashlib.sha256(open(ev_path, "rb").read()).hexdigest(),
        "boundary_rows_relaxed_to_1_witness": [r["id"] for r in rows if r.get("boundary_threshold_relaxed")],
        "rows_with_conditional_affected": sum(1 for r in rows if (r.get("expected_applicability") or {}).get("affected_conditional")),
    }
    json.dump(summary, open(os.path.join(HERE, "label_stats.json"), "w", encoding="utf-8"), indent=1)
    print(json.dumps({k: summary[k] for k in ("n_rows", "by_split", "by_stratum_split", "stats")}, indent=None))


if __name__ == "__main__":
    main()
