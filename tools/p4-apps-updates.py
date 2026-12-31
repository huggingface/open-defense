#!/usr/bin/env python3
"""P4.7 app and browser updates, and machines waiting for a reboot: read-only, zero network.

Every source is a local cache or local state; nothing here asks a server for new versions:
  - Browsers (Chrome, Chromium, Brave, Firefox, Edge, Vivaldi, Opera...):
      Linux: installed dpkg packages crossed with `apt list --upgradable` (the local apt lists, as old
      as the last `apt update`; older than 14 days = not_checked unless something is already outdated).
      macOS: Homebrew casks (below), and the version + mtime of each app's Info.plist in /Applications
      and ~/Applications: not updated for more than 45 days = MEDIUM (cautious: confirm in the
      browser's About page, e.g. chrome://settings/help).
  - Apps: Homebrew `brew outdated --json=v2` run with HOMEBREW_NO_AUTO_UPDATE=1 and only when the local
    API cache exists (otherwise brew would download it); on macOS it also runs inside sandbox-exec with
    all network denied, so a brew that tried to reach the network fails (not_checked) instead.
    Casks and network-facing formulae (openssh, curl, openssl, git, node, tailscale...) = MEDIUM,
    other formulae = one INFO line. Linux: network-facing or -security apt packages = MEDIUM.
  - Snap / Flatpak: inventory only. `snap refresh --list` and `flatpak remote-ls --updates` contact
    the stores (LOOKUP), so their update state stays not_checked in Pass 1.
  - Reboot pending: /var/run/reboot-required (+ count and first 5 packages of .pkgs; HIGH when older than
    14 days), newest kernel in /lib/modules vs `uname -r`, macOS updates marked "Action: restart" in the
    cached `softwareupdate --list --no-scan` output already saved by step 4.1 (no new softwareupdate call).
Writes JSON with status ok | finding | not_checked per item. A missing tool, unreadable source or
timeout is not_checked, never ok.

Usage:
  python3 -B ./tools/p4-apps-updates.py --updates-file ./audit/evidence/P4-updates.txt --out ./audit/evidence/P4-apps-updates.json
"""
import argparse
import glob
import json
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import time

DAY = 86400
STALE_CACHE_DAYS = 14
BROWSER_STALE_DAYS = 45
REBOOT_HIGH_DAYS = 14

LINUX_BROWSERS = {
    "google-chrome-stable", "google-chrome-beta", "google-chrome-unstable", "chromium", "chromium-browser",
    "brave-browser", "brave-browser-beta", "firefox", "firefox-esr", "microsoft-edge-stable", "vivaldi-stable",
    "opera-stable", "librewolf",
}
BROWSER_CASKS = {
    "google-chrome", "google-chrome@beta", "google-chrome@dev", "chromium", "ungoogled-chromium", "brave-browser",
    "firefox", "firefox@esr", "firefox@developer-edition", "firefox@beta", "microsoft-edge", "arc", "vivaldi",
    "opera", "librewolf", "zen", "zen-browser", "orion",
}
MAC_BROWSER_APPS = [
    "Google Chrome.app", "Google Chrome Beta.app", "Chromium.app", "Brave Browser.app", "Firefox.app",
    "Firefox Developer Edition.app", "Microsoft Edge.app", "Arc.app", "Vivaldi.app", "Opera.app", "LibreWolf.app",
    "Zen.app", "Zen Browser.app", "Orion.app",
]
# Packages that parse untrusted network input or hold remote access: outdated = MEDIUM, not INFO.
NETWORK_PACKAGES = {
    "openssh", "openssh-server", "openssh-client", "openssh-sftp-server", "curl", "libcurl4", "libcurl4t64", "wget",
    "openssl", "openssl@3", "openssl@1.1", "libssl3", "libssl3t64", "gnutls", "libgnutls30", "libgnutls30t64",
    "libssh", "libssh2", "libssh-4", "git", "node", "nodejs", "tailscale", "nginx", "apache2", "httpd", "caddy",
    "ollama", "docker", "docker-ce", "containerd", "containerd.io", "colima", "samba", "cups", "avahi-daemon",
    "exim4", "postfix", "bind9", "dnsmasq", "unbound", "sudo", "gnupg", "gpg", "rsync", "nmap", "python3",
    "libc6", "systemd", "openvpn", "wireguard-tools", "squid",
}


def now():
    return float(os.environ.get("OD_NOW") or time.time())


def run(cmd, timeout=60, env=None):
    e = dict(os.environ, LC_ALL="C", LANG="C")
    if env:
        e.update(env)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env=e)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return "timeout", "", ""
    except OSError as exc:
        return None, "", str(exc)


def age_days(path):
    try:
        return round((now() - os.path.getmtime(path)) / DAY, 1)
    except OSError:
        return None


def rp(root, path):
    """Path under an optional test root (absolute host path when root is empty)."""
    return os.path.join(root, path.lstrip("/")) if root else path


def detect_platform():
    p = os.environ.get("OD_PLATFORM") or platform.system()
    return {"Linux": "linux", "Darwin": "macos"}.get(p, p.lower())


# --------------------------------------------------------------------------- Linux: dpkg + apt

def dpkg_installed():
    if not shutil.which("dpkg-query"):
        return None
    rc, out, _ = run(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n"])
    if rc != 0:
        return None
    pk = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[2].startswith("ii"):
            pk[parts[0].split(":")[0]] = parts[1]
    return pk


def apt_upgradable():
    """{pkg: (suite, new_version, old_version)} from the local apt lists. None if apt cannot be read."""
    if not shutil.which("apt"):
        return None
    rc, out, _ = run(["apt", "list", "--upgradable"])
    if rc != 0:
        return None
    up = {}
    for line in out.splitlines():
        m = re.match(r"^([^/\s]+)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from:\s*([^\]]+)\]", line.strip())
        if m:
            up[m.group(1)] = (m.group(2), m.group(3), m.group(4).strip())
    return up


def apt_cache_age(root):
    files = glob.glob(rp(root, "/var/lib/apt/lists/*Release")) + glob.glob(rp(root, "/var/lib/apt/lists/*InRelease"))
    ages = [a for a in (age_days(f) for f in files) if a is not None]
    return min(ages) if ages else None


def linux_checks(root):
    """(browser_item, app_item, other_item, cache_info) for dpkg/apt systems."""
    inst = dpkg_installed()
    if inst is None:
        nc = {"status": "not_checked", "detail": "no dpkg/apt on this system (rpm, pacman or a tarball install are not read)"}
        return ({"check": "browser_updates", **nc}, {"check": "app_updates", **nc}, {"check": "other_updates", **nc}, {})
    up = apt_upgradable()
    age = apt_cache_age(root)
    cache = {"apt_lists_age_days": age}
    if up is None:
        nc = {"status": "not_checked", "detail": "apt list --upgradable failed (local apt lists unreadable)"}
        return ({"check": "browser_updates", **nc}, {"check": "app_updates", **nc}, {"check": "other_updates", **nc}, cache)
    stale = age is None or age > STALE_CACHE_DAYS
    stale_note = (f"local apt lists are {age} days old: versions published since are not visible (run `sudo apt update`)"
                  if age is not None else "age of the local apt lists unknown")
    browsers = sorted(p for p in inst if p in LINUX_BROWSERS)
    out_b = [{"name": p, "installed": up[p][2], "available": up[p][1], "source": "apt"} for p in browsers if p in up]
    if out_b:
        b = {"check": "browser_updates", "rule": "browser_outdated", "status": "finding", "severity": "HIGH", "outdated": out_b,
             "detail": f"{len(out_b)} outdated browser(s): " + ", ".join(f"{x['name']} {x['installed']} -> {x['available']}" for x in out_b[:5])
             + ("; " + stale_note if stale else "")}
    elif not browsers:
        b = {"check": "browser_updates", "status": "ok", "detail": "no browser installed as a dpkg package (snap/flatpak browsers: see snap_flatpak)"}
    elif stale:
        b = {"check": "browser_updates", "status": "not_checked", "detail": f"{len(browsers)} browser package(s) installed; {stale_note}"}
    else:
        b = {"check": "browser_updates", "status": "ok", "detail": f"{len(browsers)} browser package(s) up to date in apt lists {age} days old"}
    net = [{"name": p, "installed": v[2], "available": v[1], "source": "apt" + (" (security)" if "security" in v[0] else "")}
           for p, v in sorted(up.items()) if p not in LINUX_BROWSERS and (p in NETWORK_PACKAGES or "security" in v[0])]
    others = [p for p in up if p not in LINUX_BROWSERS and p not in {x["name"] for x in net}]
    if net:
        a = {"check": "app_updates", "rule": "app_outdated", "status": "finding", "severity": "MEDIUM", "outdated": net[:30],
             "detail": f"{len(net)} network-facing or security update(s) pending: " + ", ".join(x["name"] for x in net[:6])
             + ("; " + stale_note if stale else "")}
    elif stale:
        a = {"check": "app_updates", "status": "not_checked", "detail": stale_note}
    else:
        a = {"check": "app_updates", "status": "ok", "detail": "no network-facing or security update pending in the local apt lists"}
    if others:
        o = {"check": "other_updates", "rule": "other_outdated", "status": "finding", "severity": "INFO", "count": len(others),
             "detail": f"{len(others)} other package(s) upgradable (apt)"}
    else:
        o = {"check": "other_updates", "status": "not_checked" if stale else "ok", "detail": stale_note if stale else "no other upgradable package"}
    return b, a, o, cache


# --------------------------------------------------------------------------- Homebrew (macOS or Linuxbrew)

def find_brew():
    for c in (shutil.which("brew"), "/opt/homebrew/bin/brew", "/usr/local/bin/brew", "/home/linuxbrew/.linuxbrew/bin/brew"):
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


BREW_ENV = {"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_ENV_HINTS": "1",
            "HOMEBREW_NO_INSTALL_CLEANUP": "1", "HOMEBREW_NO_GITHUB_API": "1"}
NO_NET_PROFILE = "(version 1)(allow default)(deny network*)"


def brew_outdated(plat):
    """Returns (data, info). data None = not checked, info["reason"] says why."""
    brew = find_brew()
    if not brew:
        return None, {"reason": "Homebrew not installed"}
    prefix, guard = [], "HOMEBREW_NO_AUTO_UPDATE=1 and API cache present"
    if plat == "macos" and shutil.which("sandbox-exec"):
        prefix, guard = ["sandbox-exec", "-p", NO_NET_PROFILE], "sandbox-exec (network denied) + HOMEBREW_NO_AUTO_UPDATE=1"
    rc, out, _ = run(prefix + [brew, "--cache"], timeout=30, env=BREW_ENV)
    if rc != 0 or not out.strip():
        return None, {"reason": f"brew --cache failed (exit {rc})", "network_guard": guard}
    api = os.path.join(out.strip().splitlines()[-1], "api")
    caches = [os.path.join(api, n) for n in ("formula.jws.json", "cask.jws.json") if os.path.isfile(os.path.join(api, n))]
    if not caches:
        return None, {"reason": "Homebrew API cache missing (brew would download it): run `brew update` yourself, then re-run",
                      "network_guard": guard}
    ages = [a for a in (age_days(c) for c in caches) if a is not None]
    info = {"network_guard": guard, "brew_api_age_days": max(ages) if ages else None}
    rc, out, _ = run(prefix + [brew, "outdated", "--json=v2"], timeout=180, env=BREW_ENV)
    if rc == "timeout":
        info["reason"] = "brew outdated timed out"
        return None, info
    try:
        data = json.loads(out)
        if not isinstance(data, dict):
            raise ValueError("shape")
    except ValueError:
        info["reason"] = f"brew outdated gave no JSON (exit {rc})"
        return None, info
    return data, info


def _ver(lst):
    return ",".join(lst) if isinstance(lst, list) else str(lst or "")


def brew_items(data, info):
    """(browser_outdated list, app_outdated list, other count, stale flag)."""
    stale = info.get("brew_api_age_days") is None or info["brew_api_age_days"] > STALE_CACHE_DAYS
    b, a, other = [], [], 0
    for c in data.get("casks") or []:
        if not isinstance(c, dict):
            continue
        row = {"name": str(c.get("name", "?")), "installed": _ver(c.get("installed_versions")),
               "available": str(c.get("current_version", "")), "source": "brew cask"}
        (b if row["name"] in BROWSER_CASKS else a).append(row)
    for f in data.get("formulae") or []:
        if not isinstance(f, dict):
            continue
        name = str(f.get("name", "?"))
        if name in NETWORK_PACKAGES or name.split("@")[0] in NETWORK_PACKAGES:
            a.append({"name": name, "installed": _ver(f.get("installed_versions")), "available": str(f.get("current_version", "")),
                      "source": "brew formula"})
        else:
            other += 1
    return b, a, other, stale


# --------------------------------------------------------------------------- macOS app bundles

def mac_browser_bundles(root):
    out = []
    dirs = [rp(root, "/Applications")] + ([] if root else [os.path.join(os.path.expanduser("~"), "Applications")])
    for d in dirs:
        for app in MAC_BROWSER_APPS:
            plist = os.path.join(d, app, "Contents", "Info.plist")
            if not os.path.isfile(plist):
                continue
            try:
                with open(plist, "rb") as f:
                    ver = str(plistlib.load(f).get("CFBundleShortVersionString", "?"))
            except (OSError, plistlib.InvalidFileException, ValueError):
                ver = "unreadable"
            out.append({"name": app[:-4], "version": ver, "days_since_update": age_days(plist)})
    return out


# --------------------------------------------------------------------------- reboot pending

def _natkey(s):
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", s)]


def reboot_check(plat, root, updates_text):
    if plat == "macos":
        if updates_text is None:
            return {"check": "reboot_required", "status": "not_checked", "detail": "P4-updates.txt missing (step 4.1 did not run)"}
        if "No new software available" in updates_text:
            return {"check": "reboot_required", "status": "ok", "detail": "cached softwareupdate list: no pending update"}
        labels = []
        for m in re.finditer(r"^\* Label: (.+)$\n\s+Title: ([^,\n]+)[^\n]*?Action: restart", updates_text, re.M | re.I):
            labels.append(m.group(2).strip())
        labels += [m.group(1).strip() for m in re.finditer(r"^\s+(.+?)\s*\([^)]*\),.*\[restart\]", updates_text, re.M)]
        if labels:
            return {"check": "reboot_required", "rule": "reboot_required", "status": "finding", "severity": "MEDIUM", "packages": labels[:5],
                    "detail": f"{len(labels)} update(s) need a restart to install: {', '.join(labels[:5])}"}
        if "Software Update found" in updates_text or "* Label:" in updates_text:
            return {"check": "reboot_required", "status": "ok", "detail": "pending updates do not ask for a restart"}
        return {"check": "reboot_required", "status": "not_checked",
                "detail": "no cached softwareupdate list (open Software Update once); an installed update waiting for a restart is not visible otherwise"}
    if plat != "linux":
        return {"check": "reboot_required", "status": "not_checked", "detail": f"platform {plat} not supported"}
    for flag in ("/var/run/reboot-required", "/run/reboot-required"):
        fp = rp(root, flag)
        if os.path.isfile(fp):
            pkgs = []
            try:
                pkgs = [l.strip() for l in open(fp + ".pkgs", encoding="utf-8", errors="ignore") if l.strip()]
            except OSError:
                pass
            age = age_days(fp)
            sev = "HIGH" if age is not None and age > REBOOT_HIGH_DAYS else "MEDIUM"
            names = sorted(set(pkgs))
            return {"check": "reboot_required", "rule": "reboot_required", "status": "finding", "severity": sev,
                    "packages": names[:5], "package_count": len(names), "days_pending": age,
                    "detail": f"{flag} present for {age} day(s)" + (f"; {len(names)} package(s): {', '.join(names[:5])}" if names else "")}
    # No flag file (Debian only writes it with some packages): compare the running kernel with the newest installed one.
    running = os.environ.get("OD_UNAME_R") or platform.release()
    mods = rp(root, "/lib/modules")
    try:
        kernels = sorted((k for k in os.listdir(mods) if os.path.isdir(os.path.join(mods, k)) and re.match(r"^\d", k)), key=_natkey)
    except OSError:
        kernels = []
    if not kernels or running not in kernels:
        return {"check": "reboot_required", "status": "not_checked",
                "detail": f"no {'/var/run/reboot-required'} and the running kernel {running} is not in /lib/modules (container or custom kernel)"}
    newest = kernels[-1]
    if newest != running and _natkey(newest) > _natkey(running):
        age = age_days(os.path.join(mods, newest))
        sev = "HIGH" if age is not None and age > REBOOT_HIGH_DAYS else "MEDIUM"
        return {"check": "reboot_required", "rule": "reboot_required", "status": "finding", "severity": sev, "packages": [f"linux kernel {newest}"],
                "days_pending": age, "detail": f"running kernel {running}, newer kernel {newest} installed {age} day(s) ago: reboot to use it"}
    return {"check": "reboot_required", "status": "ok",
            "detail": f"running the newest installed kernel ({running}); no reboot-required flag (restarts of updated libraries are not checked)"}


# --------------------------------------------------------------------------- snap / flatpak

def snap_flatpak():
    inv, notes = {}, []
    if shutil.which("snap"):
        rc, out, _ = run(["snap", "list"], timeout=30)
        if rc == 0:
            inv["snap"] = [l.split()[0] for l in out.splitlines()[1:] if l.strip()][:60]
        else:
            notes.append(f"snap list failed (exit {rc})")
    if shutil.which("flatpak"):
        rc, out, _ = run(["flatpak", "list", "--app", "--columns=application"], timeout=30)
        if rc == 0:
            inv["flatpak"] = [l.strip() for l in out.splitlines() if l.strip() and l.strip() != "Application ID"][:60]
        else:
            notes.append(f"flatpak list failed (exit {rc})")
    if not inv and not notes:
        return {"check": "snap_flatpak", "status": "ok", "detail": "snap and flatpak not installed"}
    n = {k: len(v) for k, v in inv.items()}
    return {"check": "snap_flatpak", "status": "not_checked", "inventory": inv,
            "detail": ", ".join(f"{v} {k} app(s) installed" for k, v in n.items()) + "; their update check contacts the store (LOOKUP), "
                      "not run in Pass 1: run `snap refresh --list` / `flatpak remote-ls --updates` yourself" + ("; " + "; ".join(notes) if notes else "")}


# --------------------------------------------------------------------------- main

def collect(plat, root="", updates_text=None):
    items, cache = [], {}
    if plat == "linux":
        b, a, o, cache = linux_checks(root)
        data, info = (brew_outdated(plat) if find_brew() else (None, {}))
        if data is not None:  # Linuxbrew next to apt: add its findings
            bb, ba, bo, _ = brew_items(data, info)
            cache.update({k: v for k, v in info.items() if k != "reason"})
            if ba:
                a = {"check": "app_updates", "rule": "app_outdated", "status": "finding", "severity": "MEDIUM",
                     "outdated": (a.get("outdated") or []) + ba, "detail": (a.get("detail", "") + "; " if a.get("status") == "finding" else "")
                     + f"{len(ba)} Homebrew package(s) outdated: " + ", ".join(x["name"] for x in ba[:6])}
        items += [b, a, o]
    elif plat == "macos":
        data, info = brew_outdated(plat)
        cache.update({k: v for k, v in info.items() if k != "reason"})
        bundles = mac_browser_bundles(root)
        bb, ba, bo, stale = brew_items(data, info) if data is not None else ([], [], 0, True)
        brew_note = "" if data is not None else f"Homebrew not checked: {info.get('reason')}"
        stale_note = f"Homebrew API cache {info.get('brew_api_age_days')} days old (run `brew update`)" if data is not None and stale else ""
        old = [x for x in bundles if x["days_since_update"] is not None and x["days_since_update"] > BROWSER_STALE_DAYS
               and x["name"].lower().replace(" ", "-") not in {r["name"] for r in bb}]
        if bb:
            b = {"check": "browser_updates", "rule": "browser_outdated", "status": "finding", "severity": "HIGH", "outdated": bb,
                 "detail": f"{len(bb)} outdated browser(s) (Homebrew): " + ", ".join(f"{x['name']} {x['installed']} -> {x['available']}" for x in bb[:5])}
        elif old:
            b = {"check": "browser_updates", "rule": "browser_stale", "status": "finding", "severity": "MEDIUM",
                 "stale": old, "detail": "browser app not updated for more than 45 days (cautious, from Info.plist mtime): "
                 + ", ".join(f"{x['name']} {x['version']} ({x['days_since_update']} d)" for x in old[:5])
                 + "; open its About page (chrome://settings/help, about:preferences) to update and relaunch"}
        elif bundles:
            b = {"check": "browser_updates", "status": "ok", "installed": bundles,
                 "detail": f"{len(bundles)} browser app(s) updated within {BROWSER_STALE_DAYS} days (Info.plist mtime; relaunch not verified)"}
        else:
            b = {"check": "browser_updates", "status": "ok", "detail": "no third-party browser app found (Safari updates with macOS)"}
        if old and bb:
            b["stale"] = old
        if data is None:
            a = {"check": "app_updates", "status": "not_checked", "detail": brew_note + "; App Store and manually installed apps are never read"}
            o = {"check": "other_updates", "status": "not_checked", "detail": brew_note}
        else:
            if ba:
                a = {"check": "app_updates", "rule": "app_outdated", "status": "finding", "severity": "MEDIUM", "outdated": ba[:30],
                     "detail": f"{len(ba)} outdated cask(s) or network-facing formula(e): " + ", ".join(x["name"] for x in ba[:6])
                     + ("; " + stale_note if stale_note else "")}
            elif stale:
                a = {"check": "app_updates", "status": "not_checked", "detail": stale_note or "Homebrew API cache age unknown"}
            else:
                a = {"check": "app_updates", "status": "ok", "detail": "no outdated Homebrew cask or network-facing formula (App Store apps not read)"}
            o = ({"check": "other_updates", "rule": "other_outdated", "status": "finding", "severity": "INFO", "count": bo,
                  "detail": f"{bo} outdated formulae (command-line tools)"} if bo else
                 {"check": "other_updates", "status": "not_checked" if stale else "ok", "detail": stale_note or "no other outdated formula"})
        items += [b, a, o]
    else:
        nc = {"status": "not_checked", "detail": f"platform {plat} not supported"}
        items += [{"check": c, **nc} for c in ("browser_updates", "app_updates", "other_updates")]
    items.append(snap_flatpak())
    items.append(reboot_check(plat, root, updates_text))
    return items, cache


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--updates-file", default="./audit/evidence/P4-updates.txt", help="P4-updates.txt from step 4.1 (macOS restart flags)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--root", default=os.environ.get("OD_SYSTEM_ROOT", ""), help=argparse.SUPPRESS)
    ap.add_argument("--platform", default="", help="linux or macos (default: this host)")
    args = ap.parse_args(argv)
    os.umask(0o077)
    plat = args.platform or detect_platform()
    try:
        updates_text = open(args.updates_file, encoding="utf-8", errors="ignore").read()
    except OSError:
        updates_text = None
    items, cache = collect(plat, args.root, updates_text)
    res = {"check": "P4-apps-updates", "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "platform": plat,
           "network": "none (local caches only; snap/flatpak update checks skipped)", "cache": cache, "items": items}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
        f.write("\n")
    os.chmod(args.out, 0o600)
    print("P4_APPS " + " ".join(f"{i['check']}={i['status']}" for i in items))
    return 0


if __name__ == "__main__":
    sys.exit(main())
