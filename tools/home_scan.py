#!/usr/bin/env python3
"""T4 "the home network": what is on your LAN, what your router opened to the internet, and what the
internet really reaches. ACTIVE: called by `open-defense test home`, which is a dry run without --go.

Three modes (one per run, results merged into ./audit/evidence/T4-home.json):
  lan (default)        nmap -sT -sV on your own LAN subnet, matched against the CISA KEV catalogue
                       (optional: NVD by exact CPE, nuclei read-only templates, default-login check),
                       plus `upnpc -l` (port mappings your router opened, read-only).
  --record-public-ip   at home, on the home network: store the home egress IP(s) (IPv4 + global IPv6 seen
                       locally) in ./audit/T4-home-ip.json. The external target is never typed by hand.
  --external           from ANOTHER network (tip: switch the laptop to your phone's hotspot): nmap the
                       recorded IPs only. Refused while the current egress IP is the recorded one
                       (a hairpin self-scan through your own router proves nothing).

Guards enforced here (not in a prompt):
  - LAN target: RFC1918 only (10/8, 172.16/12, 192.168/16) and a prefix of /22 or smaller (<= 1024 hosts).
  - nuclei only with --with-nuclei and the fixed -exclude-tags list (no dos, fuzz, injection, brute force);
    default credentials only with --check-default-creds, on panels found by this run, rate 2/s, one at a time.
  - Never stored: passwords, HTTP bodies, cookies, banners. The nmap XML is rewritten without service
    fingerprints and script output; nuclei output is filtered in memory (template-id, host, severity,
    matched-at) and its raw JSON is never written.
  - Optional tools (nmap, upnpc from miniupnpc, nuclei) are detected on PATH and their version recorded;
    missing = not_checked, never ok. KEV/NVD/egress-IP lookups are LOOKUP: offline = not_checked.

Severity rules (fixed here, not decided by a model):
  T4-DEFAULT-CRED-CONFIRMED   CRITICAL  a default login worked (template id + host:port only)
  T4-UPNP-EXPOSED-SENSITIVE   CRITICAL  UPnP mapping of an admin/remote/DB port (22, 3389, 5900, 5432, 6379...)
  T4-EXT-PORT-OPEN            CRITICAL  admin/DB/VNC/RDP port open from the internet; HIGH for any other open port
  T4-UPNP-EXPOSED             HIGH      any other UPnP mapping (open to the internet even if nothing listens)
  T4-LAN-KEV-CANDIDATE        HIGH      vendor/product of a LAN service appears in KEV (candidate: check the firmware)
  T4-LAN-NVD-CVE              HIGH/MED  --with-nvd: CVE for the exact CPE, in KEV or CVSS >= 7.0 (reachability UNKNOWN)
  T4-WEB-EXPOSURE             template  --with-nuclei: exposure/misconfig template matched (its own severity)
  T4-ADMIN-PANEL-FOUND        LOW       an admin or login page on the LAN (no login attempted)
"""
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName="
EGRESS_URLS = {"v4": "https://api.ipify.org", "v6": "https://api6.ipify.org"}
KEV_MAX_AGE_DAYS = 7
RECORD_MAX_AGE_H = 24
NVD_DELAY_S = 6.0
NVD_MAX_QUERIES = 20
MAX_V6_TARGETS = 32
RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
MIN_PREFIX = 22
NUCLEI_TAGS = "panel,login,exposure,misconfig,tech"
NUCLEI_EXCLUDE = ("dos,fuzz,intrusive,sqli,rce,xss,ssrf,lfi,file-upload,bruteforce,default-login,"
                  "cve,oast,xxe,ssti,cmdi,auth-bypass,takeover")
# default-login templates are kept (that is the point), including the ones filed as a CVE for a hardcoded login.
CREDS_EXCLUDE = "dos,fuzz,sqli,rce,xss,ssrf,lfi,file-upload,oast,xxe,ssti,cmdi,auth-bypass,takeover"
# Admin, remote-access and database ports: CRITICAL when reachable from the internet or mapped by UPnP.
SENSITIVE_PORTS = {21, 22, 23, 139, 445, 1433, 2375, 2376, 3306, 3389, 5000, 5001, 5432, 5900, 5901, 5902, 5903,
                   6379, 8080, 8291, 8443, 9200, 9222, 11434, 27017}
# nmap's top 100 TCP ports (fixed copy of `nmap --top-ports 100`), plus ports home devices and agents use that
# the top 100 miss (Plex, Home Assistant, Synology, MikroTik Winbox, Ollama, Chrome DevTools, Docker API, Redis,
# TR-069, MQTT...). The external scan lists them explicitly (-p), with UPnP-mapped ports when known.
TOP100_TCP = (7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144, 179, 199,
              389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
              1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389,
              3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070,
              8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157)
HOME_EXTRA_PORTS = {32400, 8123, 5001, 8291, 11434, 9222, 2375, 2376, 6379, 7547, 1883, 8883, 8086, 9000, 9090, 8006,
                    5601, 9200, 27017, 3389, 5901, 51413, 8384, 4443, 10443, 8880}
MAX_EXT_PORTS = 300
HTTP_SERVICES = re.compile(r"^(http|https|http-alt|http-proxy|https-alt|ssl/http|upnp|ipp)$")
ADMIN_HINT = re.compile(r"router|admin|config|login|diskstation|\bnas\b|camera|webcam|ipcam|dvr|nvr|printer|management|"
                        r"web ?ui|gateway|modem|mikrotik|routeros|ubiquiti|unifi|synology|qnap|hikvision|dahua|tp-?link|"
                        r"netgear|asus|fritz|openwrt|luci|pfsense|opnsense|home ?assistant|plex", re.I)
LOCKOUT_WARNING = ("--check-default-creds sends real login attempts to the panels found: some devices (Synology NAS, "
                   "routers, cameras) lock the account or block your IP after 3-5 failures. Run it only on devices "
                   "you own, when a lockout would not hurt, and never on a shared or company network.")
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class HomeError(Exception):
    """A refused target or an unusable setup: the message says what to do; no traffic was sent."""


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def mkdir_private(path):
    if os.path.islink(path):
        raise HomeError(f"refusing to use {path}: it is a symlink")
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


def write_private(path, text):
    if os.path.islink(path):
        raise HomeError(f"refusing to write through symlink {path}")
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".od-t4-", dir=d)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def default_runner(cmd, timeout):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           env=dict(os.environ, LC_ALL="C", LANG="C"))
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return "timeout", "", ""
    except OSError as e:
        return None, "", str(e)


def default_fetch(url, timeout=20, max_bytes=30 * 1024 * 1024):
    req = urllib.request.Request(url, headers={"User-Agent": "open-defense-t4"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310  fixed https URLs only
        data = r.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("response too large")
    return data


# --------------------------------------------------------------------------- guards

def validate_cidr(cidr):
    """RFC1918 only, prefix >= /22. Returns the normalized network string or raises HomeError."""
    try:
        net = ipaddress.ip_network(str(cidr).strip(), strict=False)
    except ValueError:
        raise HomeError(f"--cidr {cidr!r} is not a valid IPv4 network (for example 192.168.1.0/24)")
    if net.version != 4:
        raise HomeError("--cidr must be IPv4 (RFC1918); global IPv6 devices are covered by --record-public-ip / --external")
    if not any(net.subnet_of(r) for r in RFC1918):
        raise HomeError(f"refusing {net}: only private RFC1918 ranges (10/8, 172.16/12, 192.168/16) are scanned")
    if net.prefixlen < MIN_PREFIX:
        raise HomeError(f"refusing {net}: prefix /{net.prefixlen} is larger than /{MIN_PREFIX} (max 1024 addresses); pass --cidr with your home subnet")
    return str(net)


def detect_lan_cidr(runner=default_runner):
    """The subnet of the interface holding the default route (Linux `ip`, macOS `route` + `ifconfig`). Local reads only."""
    if shutil.which("ip"):
        rc, out, _ = runner(["ip", "-4", "route", "show", "default"], 10)
        m = re.search(r"\bdev (\S+)", out or "") if rc == 0 else None
        if m:
            rc, out, _ = runner(["ip", "-4", "-o", "addr", "show", "dev", m.group(1)], 10)
            a = re.search(r"\binet (\d+\.\d+\.\d+\.\d+/\d+)", out or "") if rc == 0 else None
            if a:
                return str(ipaddress.ip_interface(a.group(1)).network)
    if shutil.which("route") and shutil.which("ifconfig"):
        rc, out, _ = runner(["route", "-n", "get", "default"], 10)
        m = re.search(r"interface:\s*(\S+)", out or "") if rc == 0 else None
        if m:
            rc, out, _ = runner(["ifconfig", m.group(1)], 10)
            a = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-f]+)", out or "") if rc == 0 else None
            if a:
                mask = str(ipaddress.ip_address(int(a.group(2), 16)))
                return str(ipaddress.ip_interface(f"{a.group(1)}/{mask}").network)
    raise HomeError("could not find this machine's LAN subnet (no default route on a private address): pass --cidr")


def tool_info(name, runner=default_runner, which=shutil.which):
    path = which(name)
    if not path:
        return None
    if name == "upnpc":  # never run upnpc just for its version: it is read from the header of `upnpc -l`
        return {"path": path, "version": "read at run time"}
    args = {"nmap": ["--version"], "nuclei": ["-version", "-duc"]}.get(name, ["--version"])
    rc, out, err = runner([path] + args, 15)
    text = (out or "") + "\n" + (err or "")
    m = re.search(r"(?:Nmap version|Engine Version:?|version)\s*v?(\d+(?:\.\d+)+)", text, re.I)
    return {"path": path, "version": m.group(1) if m else "unknown"}


# --------------------------------------------------------------------------- commands

def nmap_lan_cmd(nmap, cidr):
    # -n: no reverse DNS (identify devices in your router's DHCP list); -oX -: XML on stdout, sanitized before saving
    return [nmap, "-sT", "-sV", "--version-intensity", "5", "--top-ports", "200", "--max-rate", "50", "-T3", "-n", "-oX", "-", cidr]


def ext_ports(extra=()):
    """nmap's top 100 TCP + sensitive and home ports + UPnP-mapped ports (capped), sorted."""
    ports = set(TOP100_TCP) | SENSITIVE_PORTS | HOME_EXTRA_PORTS
    for x in extra:
        if isinstance(x, int) and 0 < x < 65536 and len(ports) < MAX_EXT_PORTS:
            ports.add(x)
    return sorted(ports)


def nmap_ext_cmd(nmap, ip, extra_ports=()):
    v6 = ipaddress.ip_address(ip).version == 6
    plist = ",".join(str(x) for x in ext_ports(extra_ports))
    return [nmap] + (["-6"] if v6 else []) + ["-Pn", "-sT", "-p", "T:" + plist, "--max-rate", "20", "-T3", "-n", "-oX", "-", ip]


def nuclei_cmd(nuclei, targets_file):
    return [nuclei, "-l", targets_file, "-tags", NUCLEI_TAGS, "-exclude-tags", NUCLEI_EXCLUDE, "-rl", "10", "-c", "5",
            "-timeout", "5", "-jsonl", "-silent", "-omit-raw", "-duc", "-nc", "-ni"]


def creds_cmd(nuclei, targets_file):
    return [nuclei, "-l", targets_file, "-tags", "default-login", "-exclude-tags", CREDS_EXCLUDE, "-rl", "2", "-c", "1",
            "-timeout", "5", "-jsonl", "-silent", "-omit-raw", "-duc", "-nc", "-ni"]


# --------------------------------------------------------------------------- parsers

def parse_nmap_xml(text):
    """(hosts, sanitized_xml). hosts: [{ip, ports: [{port, proto, service, product, version, tunnel, cpe}]}]
    Only open ports. Service fingerprints, script output and banners are dropped."""
    root = ET.fromstring(text)
    hosts = []
    for h in root.findall("host"):
        addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        ports = []
        for p in h.findall("./ports/port"):
            for s in p.findall("script"):
                p.remove(s)
            st = p.find("state")
            svc = p.find("service")
            if svc is not None:
                for k in ("servicefp",):
                    svc.attrib.pop(k, None)
            if st is None or st.get("state") != "open":
                continue
            ports.append({
                "port": int(p.get("portid")), "proto": p.get("protocol", "tcp"),
                "service": (svc.get("name", "") if svc is not None else ""),
                "product": (svc.get("product", "") if svc is not None else "")[:80],
                "version": (svc.get("version", "") if svc is not None else "")[:40],
                "extrainfo": (svc.get("extrainfo", "") if svc is not None else "")[:80],
                "tunnel": (svc.get("tunnel", "") if svc is not None else ""),
                "cpe": [c.text.strip() for c in (svc.findall("cpe") if svc is not None else []) if c.text][:5],
            })
        for s in h.findall("hostscript"):
            h.remove(s)
        hosts.append({"ip": addr, "ports": ports})
    for s in root.iter("script"):
        s.attrib.pop("output", None)
        s.text = None
    return hosts, ET.tostring(root, encoding="unicode")


UPNP_MAP_RE = re.compile(r"^\s*\d+\s+(TCP|UDP)\s+(\d+)->(\[?[0-9a-fA-F:.]+\]?):(\d+)\s+'([^']*)'", re.M)


def parse_upnpc(text):
    """{"igd": bool, "external_ip": str|None, "mappings": [...]} or None when the output is not recognized."""
    t = text or ""
    if re.search(r"No IGD UPnP Device found|No valid UPNP Internet Gateway Device found|No IGD UPnP Device", t, re.I):
        return {"igd": False, "external_ip": None, "mappings": []}
    if not re.search(r"Found (a\s+)?valid IGD|ExternalIPAddress|i protocol exPort", t, re.I):
        return None
    ext = re.search(r"ExternalIPAddress\s*=\s*([0-9a-fA-F:.]+)", t)
    maps = []
    for m in UPNP_MAP_RE.finditer(t):
        desc = re.sub(r"[^\w .:/@()+-]", "", m.group(5))[:60]
        maps.append({"proto": m.group(1), "external_port": int(m.group(2)), "internal_host": m.group(3).strip("[]"),
                     "internal_port": int(m.group(4)), "description": desc})
    return {"igd": True, "external_ip": ext.group(1) if ext else None, "mappings": maps}


def parse_nuclei_jsonl(text):
    """Keep only template-id, host, severity, matched-at (+ tags to classify). Never bodies, cookies or credentials."""
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        info = d.get("info") or {}
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",")]
        matched = str(d.get("matched-at") or d.get("host") or "")
        u = urllib.parse.urlsplit(matched) if "://" in matched else None
        if u is not None:  # drop userinfo, query and fragment: they can carry tokens
            try:
                port = u.port
            except ValueError:
                port = None
            h = u.hostname or ""
            h = f"[{h}]" if ":" in h else h
            matched = urllib.parse.urlunsplit((u.scheme, h + (f":{port}" if port else ""), u.path, "", ""))
        out.append({"template_id": str(d.get("template-id") or d.get("templateID") or "")[:100], "host": str(d.get("host") or "")[:200],
                    "severity": str(info.get("severity") or "info").upper(), "matched_at": matched[:300],
                    "tags": [str(t)[:30] for t in tags][:12]})
    return out


def _norm(s):
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\([^)]*\)", "", str(s or "").lower()))


def _cpe_parts(cpe):
    """cpe:/a:vendor:product:version or cpe:2.3:a:vendor:product:version... -> (part, vendor, product, version)."""
    if cpe.startswith("cpe:2.3:"):
        f = cpe.split(":")
        return (f[2], f[3], f[4], f[5] if len(f) > 5 and f[5] not in ("*", "-") else "") if len(f) > 4 else None
    if cpe.startswith("cpe:/"):
        f = cpe[5:].split(":")
        return (f[0], f[1] if len(f) > 1 else "", f[2] if len(f) > 2 else "", f[3] if len(f) > 3 else "") if len(f) > 2 else None
    return None


def kev_match(hosts, kev):
    """Candidates: vendor and product of a LAN service (from its CPE, or the product string) appear in KEV."""
    idx = {}
    for v in kev:
        vend, prod = _norm(v.get("vendorProject")), _norm(v.get("product"))
        if len(vend) >= 3 and len(prod) >= 3:
            idx.setdefault((vend, prod), []).append(v.get("cveID", "?"))
    findings = []
    for h in hosts:
        for p in h["ports"]:
            cands = []
            for c in p.get("cpe", []):
                parts = _cpe_parts(c)
                if parts and parts[1] and parts[2]:
                    cands.append((_norm(parts[1]), _norm(parts[2])))
            label = _norm(f"{p.get('product', '')} {p.get('extrainfo', '')}")
            hits = set()
            for (vend, prod), cves in idx.items():
                # substring matches need at least 4 characters on the CPE side ("os" must not match "routeros")
                ok = any((cv == vend or (len(cv) >= 4 and (cv in vend or vend in cv)))
                         and (cp == prod or (len(cp) >= 4 and (prod in cp or cp in prod)))
                         for cv, cp in cands)
                if not ok and label:
                    ok = vend in label and prod in label
                if ok:
                    hits.update(cves)
            if hits:
                ids = sorted(hits)
                findings.append({"rule": "T4-LAN-KEV-CANDIDATE", "severity": "HIGH", "section": "lan", "target": h["ip"], "port": p["port"],
                                 "product": f"{p.get('product', '')} {p.get('version', '')}".strip()[:80], "cves": ids[:10],
                                 "detail": f"{len(ids)} known-exploited CVE(s) listed by CISA KEV for this vendor/product (e.g. {', '.join(ids[:3])}); "
                                           "candidate only: versions are not compared, check the device's firmware against each advisory and update it"})
    return findings


def nvd_cpe23(cpe):
    parts = _cpe_parts(cpe)
    if not parts or not parts[3] or not parts[1] or not parts[2]:
        return None
    if cpe.startswith("cpe:2.3:"):
        return cpe
    return f"cpe:2.3:{parts[0]}:{parts[1]}:{parts[2]}:{parts[3]}:*:*:*:*:*:*:*"


def nvd_score(cve):
    m = cve.get("metrics") or {}
    best = None
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for e in m.get(k) or []:
            s = (e.get("cvssData") or {}).get("baseScore")
            if isinstance(s, (int, float)):
                best = max(best or 0, s)
    return best


def nvd_lookup(hosts, kev_ids, fetch=default_fetch, sleep=time.sleep):
    """NVD by exact versioned CPE only (1 request / 6 s, max 20). Returns (findings, section)."""
    cpes = {}
    for h in hosts:
        for p in h["ports"]:
            for c in p.get("cpe", []):
                c23 = nvd_cpe23(c)
                if c23:
                    cpes.setdefault(c23, []).append((h["ip"], p["port"]))
    findings, queried, errors, unknown = [], 0, [], []
    for i, (c23, where) in enumerate(sorted(cpes.items())[:NVD_MAX_QUERIES]):
        if i:
            sleep(NVD_DELAY_S)
        try:
            data = json.loads(fetch(NVD_URL + urllib.parse.quote(c23, safe=":*"), 30))
        except urllib.error.HTTPError as e:
            if e.code in (400, 404):  # this CPE is unknown to NVD (nmap guessed a name): next CPE, not a dead API
                unknown.append(c23)
                queried += 1
                continue
            errors.append(f"{c23}: HTTP {e.code}")
            break
        except (OSError, ValueError, urllib.error.URLError) as e:
            errors.append(f"{c23}: {e.__class__.__name__}")
            break
        queried += 1
        keep = []
        for v in data.get("vulnerabilities") or []:
            cve = v.get("cve") or {}
            cid, score = cve.get("id"), nvd_score(cve)
            if cid and (cid in kev_ids or (score is not None and score >= 7.0)):
                keep.append((cid, score))
        if keep:
            hi = any(c in kev_ids or (s or 0) >= 9.0 for c, s in keep)
            for ip, port in where:
                findings.append({"rule": "T4-LAN-NVD-CVE", "severity": "HIGH" if hi else "MEDIUM", "section": "nvd", "target": ip, "port": port,
                                 "cpe": c23, "cves": [c for c, _ in keep][:10], "reachability": "UNKNOWN",
                                 "detail": f"{len(keep)} CVE(s) for {c23} in KEV or CVSS >= 7.0 (e.g. {', '.join(c for c, _ in keep[:3])}); reachability UNKNOWN"})
    sec = {"checked": not errors and queried == min(len(cpes), NVD_MAX_QUERIES), "cpes": len(cpes), "queried": queried,
           "skipped_over_cap": max(0, len(cpes) - NVD_MAX_QUERIES), "unknown_to_nvd": unknown[:10]}
    if errors:
        sec.update({"status": "not_checked", "reason": "NVD unreachable or rate-limited: " + "; ".join(errors)})
    else:
        sec["status"] = "finding" if findings else "ok"
    return findings, sec


def http_urls(hosts):
    urls = []
    for h in hosts:
        for p in h["ports"]:
            svc = p.get("service", "")
            if HTTP_SERVICES.match(svc) or p["port"] in (80, 443, 8080, 8443, 5000, 5001, 8000, 8008, 8081, 8888):
                tls = p.get("tunnel") == "ssl" or svc.startswith("https") or p["port"] in (443, 8443, 5001)
                host = f"[{h['ip']}]" if ":" in h["ip"] else h["ip"]
                urls.append(f"{'https' if tls else 'http'}://{host}:{p['port']}")
    return sorted(set(urls))


def admin_findings(hosts):
    out = []
    for h in hosts:
        for p in h["ports"]:
            text = f"{p.get('product', '')} {p.get('extrainfo', '')}"
            if (HTTP_SERVICES.match(p.get("service", "")) or p["port"] in (80, 443, 8080, 8443)) and ADMIN_HINT.search(text):
                out.append({"rule": "T4-ADMIN-PANEL-FOUND", "severity": "LOW", "section": "lan", "target": h["ip"], "port": p["port"],
                            "detail": f"admin or login web interface ({text.strip()[:60]}): make sure its default password was changed "
                                      "and it is not reachable from the internet (no login attempted)"})
    return out


def nuclei_findings(results):
    out, panels = [], set()
    for r in results:
        tags = set(r.get("tags") or [])
        host, port = _host_port(r.get("matched_at") or r.get("host"))
        if tags & {"panel", "login"}:
            out.append({"rule": "T4-ADMIN-PANEL-FOUND", "severity": "LOW", "section": "nuclei", "target": host, "port": port,
                        "template_id": r["template_id"], "detail": f"login/admin panel ({r['template_id']}): no login attempted"})
            if host:
                u = urllib.parse.urlsplit(r.get("matched_at", ""))
                if u.scheme in ("http", "https") and u.hostname:
                    panels.add(f"{u.scheme}://{u.netloc}")
        elif tags & {"exposure", "misconfig"}:
            sev = r["severity"] if r["severity"] in SEV_ORDER else "INFO"
            out.append({"rule": "T4-WEB-EXPOSURE", "severity": sev, "section": "nuclei", "target": host, "port": port,
                        "template_id": r["template_id"], "detail": f"nuclei {r['template_id']} matched at {r['matched_at'][:120]}"})
    return out, sorted(panels)


def _host_port(url):
    u = urllib.parse.urlsplit(url if "://" in str(url) else f"http://{url}")
    try:
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        port = None
    return (u.hostname or "", port)


def upnp_findings(parsed):
    out = []
    for m in parsed["mappings"]:
        sens = m["external_port"] in SENSITIVE_PORTS or m["internal_port"] in SENSITIVE_PORTS
        out.append({"rule": "T4-UPNP-EXPOSED-SENSITIVE" if sens else "T4-UPNP-EXPOSED", "severity": "CRITICAL" if sens else "HIGH",
                    "section": "upnp", "target": m["internal_host"], "port": m["external_port"], "proto": m["proto"],
                    "detail": f"router forwards internet {m['proto']} port {m['external_port']} to {m['internal_host']}:{m['internal_port']}"
                              f" ('{m['description']}') via UPnP: open to the internet even when nothing listens"})
    return out


def external_findings(ip, hosts):
    out = []
    for h in hosts:
        for p in h["ports"]:
            sens = p["port"] in SENSITIVE_PORTS
            out.append({"rule": "T4-EXT-PORT-OPEN", "severity": "CRITICAL" if sens else "HIGH", "section": "external", "target": ip,
                        "port": p["port"], "service": p.get("service", ""),
                        "detail": f"port {p['port']}/{p['proto']} ({p.get('service') or 'unknown'}) answers from the internet"
                                  + (": admin, remote-access or database port" if sens else "")})
    return out


# --------------------------------------------------------------------------- local addresses (no traffic)

def local_global_v6(runner=default_runner):
    """Global IPv6 addresses of this machine and of LAN neighbours already in the neighbour table (local reads)."""
    addrs = set()
    cmds = []
    if shutil.which("ip"):
        cmds += [["ip", "-6", "addr", "show", "scope", "global"], ["ip", "-6", "neigh", "show"]]
    else:
        if shutil.which("ifconfig"):
            cmds.append(["ifconfig"])
        if shutil.which("ndp"):
            cmds.append(["ndp", "-an"])
    for c in cmds:
        rc, out, _ = runner(c, 10)
        if rc != 0:
            continue
        for tok in re.findall(r"(?<![0-9a-fA-F:])([0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})(?:/\d+)?", out or ""):
            try:
                ip = ipaddress.ip_address(tok.split("%")[0])
            except ValueError:
                continue
            if ip.version == 6 and ip in ipaddress.ip_network("2000::/3") and ip.is_global:
                addrs.add(str(ip))
    return sorted(addrs)[:MAX_V6_TARGETS]


def egress_ips(fetch=default_fetch):
    out = {}
    for fam, url in EGRESS_URLS.items():
        try:
            txt = fetch(url, 10).decode("ascii", "ignore").strip()
            ip = ipaddress.ip_address(txt)
            if ip.version == (4 if fam == "v4" else 6):
                out[fam] = str(ip)
        except (OSError, ValueError, urllib.error.URLError):
            continue
    return out


# --------------------------------------------------------------------------- evidence

def paths(workdir):
    audit = os.path.join(workdir, "audit")
    return {"audit": audit, "ev": os.path.join(audit, "evidence"), "raw": os.path.join(audit, "raw", "T4"),
            "out": os.path.join(audit, "evidence", "T4-home.json"), "ip": os.path.join(audit, "T4-home-ip.json"),
            "feeds": os.path.join(workdir, "feeds"), "kev": os.path.join(workdir, "feeds", "cisa-kev.json")}


def load_evidence(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and data.get("check") == "T4-home-network":
            return data
    except (OSError, ValueError):
        pass
    return {"check": "T4-home-network", "sections": {}, "findings": []}


def save_evidence(path, data, sections, findings):
    """Replace the sections run now (and their findings), keep the others, recompute coverage."""
    now = utc_now()
    for name, sec in sections.items():
        sec["generated"] = now
        data.setdefault("sections", {})[name] = sec
    run_names = set(sections)
    kept = [f for f in data.get("findings", []) if f.get("section") not in run_names]
    allf = kept + findings
    allf.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["section"], str(f.get("target")), f.get("port") or 0))
    s = data["sections"]
    need = ["lan", "kev", "upnp", "external"]
    missing = [n for n in need if not (s.get(n) or {}).get("checked")]
    data.update({"generated": now, "findings": allf, "coverage": "COMPLETE" if not missing else "INCOMPLETE", "not_checked": missing,
                 "summary": {k: sum(1 for f in allf if f["severity"] == k) for k in SEV_ORDER}})
    for k in ("lan", "upnp", "external"):  # flat flags read by coverage.yaml
        data[k] = {"checked": bool((s.get(k) or {}).get("checked")), "status": (s.get(k) or {}).get("status", "not_checked")}
    write_private(path, json.dumps(data, indent=2) + "\n")
    return data


def load_kev(p, go, fetch):
    """(entries, section). Refreshes the cached feed when older than 7 days (LOOKUP, only with go)."""
    age = None
    if os.path.isfile(p["kev"]):
        age = (time.time() - os.path.getmtime(p["kev"])) / 86400
    note = ""
    if go and (age is None or age > KEV_MAX_AGE_DAYS):
        try:
            raw = fetch(KEV_URL, 60)
            data = json.loads(raw)
            if not isinstance(data.get("vulnerabilities"), list):
                raise ValueError("no vulnerabilities list")
            mkdir_private(p["feeds"])
            write_private(p["kev"], json.dumps(data))
            age = 0.0
        except (OSError, ValueError, urllib.error.URLError) as e:
            note = f"KEV download failed ({e.__class__.__name__})"
    try:
        with open(p["kev"], encoding="utf-8") as f:
            data = json.load(f)
        vulns = data["vulnerabilities"]
    except (OSError, ValueError, KeyError, TypeError):
        return [], {"checked": False, "status": "not_checked", "reason": (note + "; " if note else "") + "no usable KEV catalogue in feeds/"}
    sec = {"checked": True, "catalog_version": str(data.get("catalogVersion", ""))[:20], "entries": len(vulns), "age_days": round(age or 0, 1)}
    if note:
        sec["note"] = note + f"; using the cached copy ({sec['age_days']} days old)"
    return vulns, sec


# --------------------------------------------------------------------------- modes

def plan_lan(workdir, cidr="", with_nvd=False, with_nuclei=False, check_default_creds=False, runner=default_runner, which=shutil.which):
    if check_default_creds and not with_nuclei:
        raise HomeError("--check-default-creds needs --with-nuclei (it tests only the panels nuclei finds)")
    net = validate_cidr(cidr or detect_lan_cidr(runner))
    tools = {n: tool_info(n, runner, which) for n in ("nmap", "upnpc", "nuclei")}
    p = paths(workdir)
    cmds = []
    if tools["nmap"]:
        cmds.append(nmap_lan_cmd(tools["nmap"]["path"], net))
    if tools["upnpc"]:
        cmds.append([tools["upnpc"]["path"], "-l"])
    if with_nuclei and tools["nuclei"]:
        cmds.append(nuclei_cmd(tools["nuclei"]["path"], os.path.join(p["raw"], "nuclei-targets.txt")))
        if check_default_creds:
            cmds.append(creds_cmd(tools["nuclei"]["path"], os.path.join(p["raw"], "panels.txt")))
    lookups = [KEV_URL + " (cached 7 days in feeds/)"] + ([NVD_URL + "<exact CPE> (1 request / 6 s, max 20)"] if with_nvd else [])
    warnings = []
    for n in ("nmap", "upnpc") + (("nuclei",) if with_nuclei else ()):
        if not tools[n]:
            warnings.append(f"{n} not found on PATH: that part will be not_checked (install it yourself: see README, optional tools)")
    if check_default_creds:
        warnings.append(LOCKOUT_WARNING)
    return {"mode": "lan", "cidr": net, "tools": tools, "commands": cmds, "lookups": lookups, "warnings": warnings, "out": p["out"]}


def run_lan(workdir, plan, with_nvd=False, with_nuclei=False, check_default_creds=False, runner=default_runner,
            fetch=default_fetch, sleep=time.sleep, timeout=1800):
    p = paths(workdir)
    for d in (p["audit"], p["ev"], os.path.join(p["audit"], "raw"), p["raw"]):
        mkdir_private(d)
    tools, sections, findings = plan["tools"], {}, []
    hosts = []
    if tools["nmap"]:
        rc, out, _ = runner(nmap_lan_cmd(tools["nmap"]["path"], plan["cidr"]), timeout)
        try:
            if rc not in (0,):
                raise ValueError(f"nmap exited {rc}")
            hosts, clean = parse_nmap_xml(out)
            write_private(os.path.join(p["raw"], "T4-nmap.xml"), clean)
            sections["lan"] = {"checked": True, "cidr": plan["cidr"], "tool": tools["nmap"], "hosts_up": len(hosts),
                               "open_ports": sum(len(h["ports"]) for h in hosts),
                               "hosts": [{"ip": h["ip"], "ports": [{k: v for k, v in x.items() if k != "extrainfo"} for x in h["ports"]]} for h in hosts]}
        except (ValueError, ET.ParseError) as e:
            sections["lan"] = {"checked": False, "status": "not_checked", "cidr": plan["cidr"], "reason": f"nmap failed or gave no XML ({e})"}
    else:
        sections["lan"] = {"checked": False, "status": "not_checked", "cidr": plan["cidr"], "reason": "nmap not installed"}
    kev, ksec = load_kev(p, True, fetch)
    if sections["lan"].get("checked"):
        if ksec["checked"]:
            kf = kev_match(hosts, kev)
            findings += kf
            ksec["status"] = "finding" if kf else "ok"
        findings += admin_findings(hosts)
        sections["lan"]["status"] = "finding" if any(f["section"] == "lan" for f in findings) else "ok"
    elif ksec["checked"]:
        ksec.update({"checked": False, "status": "not_checked", "reason": "no LAN scan to match"})
    sections["kev"] = ksec
    if with_nvd:
        if sections["lan"].get("checked"):
            kev_ids = {v.get("cveID") for v in kev}
            nf, nsec = nvd_lookup(hosts, kev_ids, fetch, sleep)
            findings += nf
            sections["nvd"] = nsec
        else:
            sections["nvd"] = {"checked": False, "status": "not_checked", "reason": "no LAN scan"}
    panels = []
    if with_nuclei:
        urls = http_urls(hosts)
        if not tools["nuclei"]:
            sections["nuclei"] = {"checked": False, "status": "not_checked", "reason": "nuclei not installed"}
        elif not urls:
            sections["nuclei"] = {"checked": True, "status": "ok", "targets": 0, "reason": "no web service found on the LAN"}
        else:
            tf = os.path.join(p["raw"], "nuclei-targets.txt")
            write_private(tf, "\n".join(urls) + "\n")
            rc, out, _ = runner(nuclei_cmd(tools["nuclei"]["path"], tf), timeout)
            if rc != 0:
                sections["nuclei"] = {"checked": False, "status": "not_checked", "reason": f"nuclei exited {rc} (templates missing? run `nuclei -update-templates` yourself)"}
            else:
                res = parse_nuclei_jsonl(out)
                write_private(os.path.join(p["raw"], "T4-nuclei.filtered.jsonl"), "".join(json.dumps(r) + "\n" for r in res))
                nf, panels = nuclei_findings(res)
                findings += nf
                sections["nuclei"] = {"checked": True, "status": "finding" if nf else "ok", "targets": len(urls), "results": len(res),
                                      "tool": tools["nuclei"], "tags": NUCLEI_TAGS, "exclude_tags": NUCLEI_EXCLUDE}
    if check_default_creds:
        if not (sections.get("nuclei") or {}).get("checked"):
            sections["default_creds"] = {"checked": False, "status": "not_checked", "reason": "nuclei did not run"}
        elif not panels:
            sections["default_creds"] = {"checked": True, "status": "ok", "panels": 0, "reason": "no login panel found: nothing tested"}
        else:
            pf = os.path.join(p["raw"], "panels.txt")
            write_private(pf, "\n".join(panels) + "\n")
            rc, out, _ = runner(creds_cmd(tools["nuclei"]["path"], pf), timeout)
            if rc != 0:
                sections["default_creds"] = {"checked": False, "status": "not_checked", "reason": f"nuclei exited {rc}"}
            else:
                hits = parse_nuclei_jsonl(out)  # in memory only: credentials in nuclei's output are never kept
                cf = []
                for r in hits:
                    host, port = _host_port(r["matched_at"] or r["host"])
                    cf.append({"rule": "T4-DEFAULT-CRED-CONFIRMED", "severity": "CRITICAL", "section": "default_creds", "target": host, "port": port,
                               "template_id": r["template_id"], "detail": f"default login accepted ({r['template_id']}) on {host}:{port}: "
                                                                          "change the password now (the password is never recorded)"})
                findings += cf
                sections["default_creds"] = {"checked": True, "status": "finding" if cf else "ok", "panels": len(panels), "warning": LOCKOUT_WARNING}
    sections["upnp"] = run_upnp(tools, runner, findings)
    return sections, findings


def run_upnp(tools, runner, findings):
    if not tools.get("upnpc"):
        return {"checked": False, "status": "not_checked", "reason": "upnpc (miniupnpc) not installed"}
    rc, out, err = runner([tools["upnpc"]["path"], "-l"], 120)
    parsed = parse_upnpc((out or "") + "\n" + (err or ""))
    if parsed is None:
        return {"checked": False, "status": "not_checked", "reason": f"upnpc -l output not recognized (exit {rc})", "tool": tools["upnpc"]}
    uf = upnp_findings(parsed)
    findings += uf
    ver = re.search(r"miniupnpc library test client, version (\S+?)\.?\s", (out or "") + (err or ""))
    tool = dict(tools["upnpc"], version=ver.group(1) if ver else "unknown")
    sec = {"checked": True, "status": "finding" if uf else "ok", "igd": parsed["igd"], "mappings": len(parsed["mappings"]), "tool": tool}
    if not parsed["igd"]:
        sec["detail"] = "no UPnP gateway answered: UPnP is off or blocked (good), or multicast is filtered on this machine"
    return sec


def record_public_ip(workdir, go=False, runner=default_runner, fetch=default_fetch, which=shutil.which):
    p = paths(workdir)
    up = tool_info("upnpc", runner, which)
    if not go:
        return {"mode": "record-public-ip", "status": "DRY_RUN", "lookups": list(EGRESS_URLS.values()),
                "commands": [[up["path"], "-l"]] if up else [], "out": p["ip"],
                "note": "Run this at home, on the home network, with every VPN off. No traffic was sent. Re-run with --go."}
    mkdir_private(p["audit"])
    eg = egress_ips(fetch)
    if not eg:
        raise HomeError("could not read this network's public IP (offline, or the IP echo service is blocked): nothing recorded")
    wan, wan_check = None, "unknown"
    if up:
        rc, out, err = runner([up["path"], "-l"], 120)
        parsed = parse_upnpc((out or "") + "\n" + (err or ""))
        wan = (parsed or {}).get("external_ip")
    v4, notes = eg.get("v4"), []
    if v4:
        ip4 = ipaddress.ip_address(v4)
        if not ip4.is_global:
            notes.append(f"egress IPv4 {v4} is not a public address: not recorded")
            v4 = None
    if wan and v4:
        w = ipaddress.ip_address(wan)
        if w in ipaddress.ip_network("100.64.0.0/10") or w.is_private:
            wan_check, v4 = "cgnat", None
            notes.append("your router's WAN address is private or CGNAT (100.64/10): the public IPv4 is shared with other "
                         "customers of your ISP, so it is not yours to scan; IPv4 not recorded")
        elif wan != v4:
            wan_check, v4 = "mismatch", None
            notes.append("the router's WAN IPv4 differs from this network's egress IPv4 (VPN, double NAT or a proxy): IPv4 not recorded")
        else:
            wan_check = "match"
    elif v4:
        notes.append("router WAN address not confirmed (no UPnP answer): make sure every VPN is off and that your router's "
                     "status page shows this WAN IPv4 before running --external")
    v6 = sorted(set(([eg["v6"]] if eg.get("v6") else []) + local_global_v6(runner)))[:MAX_V6_TARGETS]
    if not v4 and not v6:
        raise HomeError("nothing recordable: " + ("; ".join(notes) or "no public IPv4 or global IPv6"))
    rec = {"recorded": utc_now(), "recorded_epoch": int(time.time()), "v4": v4, "v6": v6, "wan_check": wan_check, "notes": notes}
    write_private(p["ip"], json.dumps(rec, indent=2) + "\n")
    return {"mode": "record-public-ip", "status": "RECORDED", "v4": v4, "v6_count": len(v6), "wan_check": wan_check,
            "out": p["ip"], "notes": notes,
            "next": ["switch this laptop to another network (your phone's hotspot), then: open-defense test home --external --go"]}


def load_record(p):
    try:
        with open(p["ip"], encoding="utf-8") as f:
            rec = json.load(f)
    except (OSError, ValueError):
        raise HomeError("no recorded home IP: at home, run `open-defense test home --record-public-ip --go` first")
    targets = ([rec["v4"]] if rec.get("v4") else []) + list(rec.get("v6") or [])
    for t in targets:
        ip = ipaddress.ip_address(t)  # raises on a hand-edited file
        if not ip.is_global:
            raise HomeError(f"recorded target {t} is not a public address: re-record at home")
    if not targets:
        raise HomeError("the recorded file holds no target: re-record at home")
    return rec, targets


def _fam(ip):
    return "v6" if ipaddress.ip_address(ip).version == 6 else "v4"


def upnp_mapped_ports(p):
    """External TCP ports the router mapped by UPnP in the last LAN run (local file, may be absent)."""
    try:
        data = load_evidence(p["out"])
    except HomeError:
        return []
    return sorted({f["port"] for f in data.get("findings", []) if f.get("section") == "upnp" and f.get("proto", "TCP") == "TCP"
                   and isinstance(f.get("port"), int)})


def plan_external(workdir, runner=default_runner, which=shutil.which):
    p = paths(workdir)
    rec, targets = load_record(p)
    nmap = tool_info("nmap", runner, which)
    age_h = (time.time() - float(rec.get("recorded_epoch") or 0)) / 3600
    warnings = list(rec.get("notes") or [])
    if age_h > RECORD_MAX_AGE_H:
        raise HomeError(f"the home IP was recorded {round(age_h)} h ago: home IPs change, re-record it at home today (--record-public-ip --go)")
    if not nmap:
        warnings.append("nmap not found on PATH: the external scan cannot run")
    extra = upnp_mapped_ports(p)
    return {"mode": "external", "targets": targets, "tools": {"nmap": nmap}, "wan_check": rec.get("wan_check"), "upnp_ports": extra,
            "commands": [nmap_ext_cmd(nmap["path"], t, extra) for t in targets] if nmap else [], "lookups": list(EGRESS_URLS.values()),
            "warnings": warnings + ["a recorded address family (IPv4 or IPv6) is scanned only if the current network has a public "
                                    "address of the same family to compare with: an IPv4-only hotspot leaves IPv6 not_checked"],
            "out": p["out"]}


def assert_off_home(rec, current):
    """Families ({"v4", "v6"}) proven off the home network. Each recorded family is compared with the SAME family of the
    current egress; a recorded family the current network cannot show is not verifiable and is left out (not scanned).
    Raises if any comparable family is still the home one, or if no recorded family can be verified."""
    current = current or {}
    verified, home = set(), []
    if rec.get("v4"):
        if current.get("v4"):
            if current["v4"] == rec["v4"]:
                home.append("the current public IPv4 is the recorded home IP")
            else:
                verified.add("v4")
    if rec.get("v6"):
        if current.get("v6"):
            cur = ipaddress.ip_address(current["v6"])
            if any(cur in ipaddress.ip_network(f"{t}/64", strict=False) for t in rec["v6"]):
                home.append("the current IPv6 is inside a home /64")
            else:
                verified.add("v6")
    if home:
        raise HomeError("; ".join(home) + ": you are still on the home network, and a scan through your own router proves "
                        "nothing. Switch to your phone's hotspot and retry")
    if not verified:
        raise HomeError("could not read a current public IP of the same family as the recorded one(s): cannot prove you "
                        "are off the home network; refusing")
    return verified


def run_external(workdir, plan, runner=default_runner, fetch=default_fetch, timeout=1800):
    p = paths(workdir)
    rec, targets = load_record(p)
    verified = assert_off_home(rec, egress_ips(fetch))
    for d in (p["audit"], p["ev"], os.path.join(p["audit"], "raw"), p["raw"]):
        mkdir_private(d)
    nmap = plan["tools"]["nmap"]
    if not nmap:
        return {"external": {"checked": False, "status": "not_checked", "reason": "nmap not installed"}}, []
    extra = plan.get("upnp_ports") or []
    recorded = {_fam(t) for t in targets}
    fam_ok = {f: f in verified for f in recorded}
    findings, errors = [], []
    scanned = 0
    for f in sorted(recorded - verified):
        errors.append(f"{'IPv4' if f == 'v4' else 'IPv6'} not scanned: the current network shows no public "
                      f"{'IPv4' if f == 'v4' else 'IPv6'} to prove it is not the home one")
    for i, t in enumerate(targets):
        fam = _fam(t)
        if fam not in verified:
            continue
        rc, out, _ = runner(nmap_ext_cmd(nmap["path"], t, extra), timeout)
        try:
            if rc != 0:
                raise ValueError(f"exit {rc}")
            hosts, clean = parse_nmap_xml(out)
            write_private(os.path.join(p["raw"], f"T4-external-{i}.xml"), clean)
            findings += external_findings(t, hosts)
            scanned += 1
        except (ValueError, ET.ParseError) as e:
            fam_ok[fam] = False
            errors.append(f"target {i} ({'IPv4' if fam == 'v4' else 'IPv6'}): nmap failed ({e})")
    checked = all(fam_ok.values())
    # never downgrade: a port found open stays a finding even when another target or family could not be scanned
    status = "finding" if findings else ("ok" if checked else "not_checked")
    sec = {"checked": checked, "status": status, "v4_checked": fam_ok.get("v4"), "v6_checked": fam_ok.get("v6"),
           "targets": len(targets), "scanned": scanned, "tool": nmap, "wan_check": rec.get("wan_check"),
           "ports": f"{len(ext_ports(extra))} TCP (nmap top 100 + home and admin ports + {len(extra)} UPnP-mapped)"}
    if errors:
        sec["reason"] = "; ".join(errors)
    return {"external": sec}, findings
