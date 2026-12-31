"""Single source of truth for the deterministic Pass-1 LOCAL steps.

Shared by tools/open-auditor.py (a model chooses which step to run) and the
`open-defense audit` CLI (runs every step in STEP_ORDER, no model). Each command
runs through ./tools/run-logged.sh from the audit root, writes raw output under ./audit/raw/
and secret-free parser output under ./audit/evidence/. Commands are read-only on
the host: they write only inside ./audit/. They mirror the [LOCAL] commands of
agent-guide.md (Linux and macOS variants).
"""

# macOS ships the Tailscale CLI inside the app bundle, not on PATH: PATH first, then the app.
TS_APP = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
TS_LOOKUP = 'TS=$(command -v tailscale || { [ -x ' + TS_APP + ' ] && echo ' + TS_APP + '; }); '
# macOS: an SSH login has no SSH_AUTH_SOCK; the launchd agent socket lives in the GUI domain.
SSH_SOCK_FALLBACK = (
    'if [ -z "${SSH_AUTH_SOCK:-}" ] && command -v launchctl >/dev/null; then SSH_AUTH_SOCK=$(launchctl getenv SSH_AUTH_SOCK 2>/dev/null); '
    '[ -n "$SSH_AUTH_SOCK" ] || SSH_AUTH_SOCK=$(launchctl print "gui/$(id -u)/com.openssh.ssh-agent" 2>/dev/null | sed -n "s/.*SSH_AUTH_SOCK => //p" | head -n 1); '
    'export SSH_AUTH_SOCK; fi; '
)
# macOS: launchd-owned listeners (sshd, Screen Sharing, Remote Management) are invisible to osquery as a normal user.
NETSTAT_DARWIN = (
    'if [ "$(uname)" = Darwin ]; then '
    'netstat -anv -p tcp 2>/dev/null | while read -r pr rq sq la fa st rest; do [ "$st" = LISTEN ] && echo "NETSTAT_LISTEN proto=$pr addr=$la"; done; '
    'netstat -anv -p udp 2>/dev/null | while read -r pr rq sq la fa rest; do case "$pr" in udp*) [ "$fa" = "*.*" ] && echo "NETSTAT_UDP proto=$pr addr=$la";; esac; done; '
    'fi; true'
)
GL = '"$GITLEAKS" --no-banner --no-color'
# Step 5.4 process names (same list as AI_AGENT_RE / AGENTISH_RE in tools/p6-privileges.py, kept in sync by a test).
PROC_NAME_RE = "claude|codex|opencode|gemini|agy|antigravity|agent|mcp|ollama|vllm|llama|chrom|brave|headless_shell|aider|goose|copilot|interpreter"
# Binaries of the OS itself (macOS system services, /usr/sbin daemons): marked sys=1, never listed for review.
SYS_PATH_RE = "^/(System|usr/libexec|usr/sbin|sbin|Library/Apple)/"

FIXED_STEPS = {
    "0": (
        'uname -a; id; df -h .; '
        '"$OSQUERYI" --version && "$GITLEAKS" version && "$OSV_SCANNER" --version && "$JQ" --version && "$SEMGREP" --version && '
        '(cd "$TOOLS_DIR" && if command -v sha256sum >/dev/null; then sha256sum -c rules.yml.sha256; else shasum -a 256 -c rules.yml.sha256; fi)'
    ),
    "P1": (
        '"$OSQUERYI" --json "SELECT name, version, platform, arch FROM os_version;" > ./audit/raw/P1-os.json && '
        '"$OSQUERYI" --json "SELECT pid, name, uid, path FROM processes;" > ./audit/raw/P1-processes.json && '
        '"$OSQUERYI" --json "SELECT pid, address, port, protocol FROM listening_ports;" > ./audit/raw/P1-listeners.json && '
        '"$JQ" -r ".[] | \\"OS: \\(.name) \\(.version) (\\(.platform)/\\(.arch))\\"" ./audit/raw/P1-os.json > ./audit/evidence/P1-host.txt && '
        '"$JQ" -r ".[] | \\"LISTEN pid=\\(.pid) proto=\\(.protocol) addr=\\(.address):\\(.port)\\"" ./audit/raw/P1-listeners.json >> ./audit/evidence/P1-host.txt && '
        '(' + NETSTAT_DARWIN + ') >> ./audit/evidence/P1-host.txt && '
        '(systemctl --user list-units --type=service --state=running --no-pager 2>/dev/null; systemctl list-units --type=service --state=running --no-pager 2>/dev/null | head -n 60; launchctl list 2>/dev/null | head -n 60) > ./audit/evidence/P1-services.txt && '
        'python3 -B ./tools/p1-units.py > ./audit/evidence/P1-unit-dirs.txt && '
        'find "$HOME" -maxdepth 5 -name ".git" -type d 2>/dev/null | sed "s|/\\.git$||" | while read -r d; do [ "$(git -C "$d" rev-parse --show-toplevel 2>/dev/null)" = "$d" ] && git -C "$d" rev-parse --verify HEAD >/dev/null 2>&1 && echo "$d"; done | sort -u > ./audit/projects.txt && '
        'python3 -B ./tools/p1-persistence.py --out-json ./audit/raw/P1-persistence.json --out-tsv ./audit/evidence/P1-persistence.tsv && '
        'echo "P1_DONE repos=$(wc -l < ./audit/projects.txt)"'
    ),
    "P2": (
        '(while read -r repo; do git -C "$repo" remote -v 2>/dev/null | grep -qE "https?://[^/@:]+:[^/@]+@|https?://(ghp_|github_pat_|hf_|glpat-)" && echo "GIT_REMOTE_CRED repo=$repo"; done < ./audit/projects.txt > ./audit/evidence/P2-git-remotes.txt || true); '
        './tools/p2-collect.sh && '
        'python3 ./tools/p2-parse.py; rc=$?; echo "P2_DONE parse_exit=$rc"; head -n 25 ./audit/evidence/P2-aggregate.txt; exit $rc'
    ),
    "P3": (
        '(' + SSH_SOCK_FALLBACK + 'ssh-add -l 2>&1 || true; for pub in "$HOME/.ssh/"*.pub; do [ -f "$pub" ] && ssh-keygen -lf "$pub"; done; '
        'for k in "$HOME/.ssh/"*; do [ -f "$k" ] && head -n 1 "$k" 2>/dev/null | grep -q "BEGIN .* PRIVATE KEY" && ssh-keygen -y -P "" -f "$k" >/dev/null 2>&1 && echo "SSH_NO_PASSPHRASE $k"; done; '
        'ls -l "$HOME/.npmrc" "$HOME/.pypirc" 2>/dev/null || true) > ./audit/evidence/P3-cli-auth.txt && echo "P3_DONE (web consoles NEEDS-HUMAN)"'
    ),
    "P4": (
        '(if command -v apt-get >/dev/null; then systemctl is-active unattended-upgrades 2>/dev/null || true; stat -c "%y %n" /var/lib/apt/periodic/upgrade-stamp /var/log/unattended-upgrades/unattended-upgrades.log 2>/dev/null || true; apt list --upgradable 2>/dev/null | head -n 30; fi; if command -v softwareupdate >/dev/null; then for k in AutomaticallyInstallMacOSUpdates AutomaticDownload CriticalUpdateInstall; do v=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate "$k" 2>/dev/null) || v=unset_default; echo "SU_PREF $k=$v"; done; softwareupdate --list --no-scan 2>&1 | head -n 60; fi; true) > ./audit/evidence/P4-updates.txt; '
        'if [ -d "$OSV_DB" ]; then i=0; while read -r proj; do [ -d "$proj" ] || continue; i=$((i+1)); "$OSV_SCANNER" scan source --offline --format json --recursive "$proj" > "./audit/raw/P4-osv-${i}.raw.json" 2> "./audit/raw/P4-osv-${i}.err"; rc=$?; [ "$rc" -eq 127 ] && echo "{\\"status\\":\\"not_checked\\",\\"reason\\":\\"missing_ecosystem_db:$proj\\"}" > "./audit/raw/P4-osv-${i}.raw.json"; [ "$rc" -eq 128 ] && echo "{\\"status\\":\\"not_checked\\",\\"reason\\":\\"no_lockfile:$proj\\"}" > "./audit/raw/P4-osv-${i}.raw.json"; done < ./audit/projects.txt; fi; '
        'python3 -B ./tools/p4-supply-chain.py --projects-file ./audit/projects.txt --out ./audit/evidence/P4-supply-chain.json >/dev/null && '
        'python3 -B ./tools/p4-agent-configs.py --projects-file ./audit/projects.txt --out ./audit/evidence/P4-agent-configs.json >/dev/null && '
        'python3 -B ./tools/p4-apps-updates.py --updates-file ./audit/evidence/P4-updates.txt --out ./audit/evidence/P4-apps-updates.json >/dev/null && '
        'python3 ./tools/p4-parse.py > ./audit/evidence/P4-vulns-summary.tsv && echo "P4_DONE rows=$(wc -l < ./audit/evidence/P4-vulns-summary.tsv)"'
    ),
    "P5": (
        '"$JQ" -r ".[] | select((.port|tonumber) as \\$p | [9222,9227,7860,11434,8000,8080,3000] | index(\\$p)) | \\"AGENT_PORT pid=\\(.pid) addr=\\(.address):\\(.port) proto=\\(.protocol)\\"" ./audit/raw/P1-listeners.json > ./audit/evidence/P5-ports.txt && '
        'python3 ./tools/p5-parse.py > ./audit/raw/P5-configs.txt && '
        '' + GL + ' dir ./audit/raw/P5-configs.txt --redact --report-format json --report-path ./audit/raw/P5-prescreen.json && '
        'cp ./audit/raw/P5-configs.txt ./audit/evidence/P5-configs.txt && '
        '"$JQ" -r ".[] | select(.name | test(\\"' + PROC_NAME_RE + '\\"; \\"i\\")) | \\"PROC pid=\\(.pid) uid=\\(.uid) name=\\(.name)\\(if ((.path // \\"\\") | test(\\"' + SYS_PATH_RE + '\\")) then \\" sys=1\\" else \\"\\" end)\\"" ./audit/raw/P1-processes.json > ./audit/evidence/P5-procs.txt && '
        'python3 -B ./tools/p5-mcp-egress.py --projects-file ./audit/projects.txt --out ./audit/raw/P5-mcp-egress.json && ' + GL + ' dir ./audit/raw/P5-mcp-egress.json --redact --report-format json --report-path ./audit/raw/P5-mcp-prescreen.json >/dev/null 2>&1 && cp ./audit/raw/P5-mcp-egress.json ./audit/evidence/P5-mcp-egress.json && '
        'python3 -B ./tools/p5-git-reach.py --projects-file ./audit/projects.txt --out ./audit/evidence/P5-git-reach.json >/dev/null && '
        'python3 -B ./tools/p5-app-telemetry.py --out ./audit/evidence/P5-app-telemetry.json >/dev/null && '
        'echo "P5_DONE"'
    ),
    "P6": (
        '(lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT 2>/dev/null || true; command -v fdesetup >/dev/null && fdesetup status 2>/dev/null || true) > ./audit/evidence/P6-disk.txt; '
        '{ command -v ufw >/dev/null && ufw status 2>&1 || true; NFT=$(command -v nft || ([ -x /usr/sbin/nft ] && echo /usr/sbin/nft)); if [ -n "$NFT" ]; then if "$NFT" list ruleset > ./audit/raw/P6-nft.txt 2>&1; then head -n 60 ./audit/raw/P6-nft.txt; else echo "nft: not_checked (needs root)"; fi; fi; systemctl is-active nftables 2>/dev/null || true; if [ "$(uname)" = Linux ]; then [ -r /etc/nftables.conf ] && head -n 40 /etc/nftables.conf || echo "/etc/nftables.conf: not_readable"; fi; F=/usr/libexec/ApplicationFirewall/socketfilterfw; if [ -x "$F" ]; then "$F" --getglobalstate; "$F" --getstealthmode; "$F" --getblockall; "$F" --getallowsigned; fi; if [ "$(uname)" = Darwin ]; then pfctl -sr 2>/dev/null | sed "s/^/PF_RULE /"; grep -hE "^[[:space:]]*(block|pass)[[:space:]].*[[:space:]]out([[:space:]]|$)" /etc/pf.conf /etc/pf.anchors/* 2>/dev/null | sed "s/^/PF_CONF /"; fi; true; } > ./audit/evidence/P6-firewall.txt; '
        '(if [ "$(id -u)" -eq 0 ] && command -v sshd >/dev/null; then sshd -T | grep -E "^(permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|allowusers|port) "; else grep -nE "^\\s*(Include|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|KbdInteractiveAuthentication|AllowUsers|Port)\\b" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null; fi) > ./audit/evidence/P6-ssh.txt || true; '
        'python3 -B ./tools/p5-mcp-egress.py --projects-file ./audit/projects.txt --firewall-file ./audit/evidence/P6-firewall.txt --out ./audit/raw/P5-mcp-egress.json && ' + GL + ' dir ./audit/raw/P5-mcp-egress.json --redact --report-format json --report-path ./audit/raw/P5-mcp-prescreen.json >/dev/null 2>&1 && cp ./audit/raw/P5-mcp-egress.json ./audit/evidence/P5-mcp-egress.json && '
        'python3 -B ./tools/p6-docker-logs.py --live-docker --out ./audit/evidence/P6-docker-logs.json >/dev/null && '
        'python3 -B ./tools/p6-device-loss.py --out ./audit/evidence/P6-device-loss.json >/dev/null && '
        'python3 -B ./tools/p6-privileges.py --procs ./audit/evidence/P5-procs.txt --out ./audit/evidence/P6-privileges.json >/dev/null && '
        'echo "P6_DONE"'
    ),
    "P7": (
        '(ip -brief addr 2>/dev/null || ifconfig -a 2>/dev/null || true) > ./audit/evidence/P7-interfaces.txt; '
        '(' + TS_LOOKUP + '[ -n "$TS" ] && "$TS" status 2>/dev/null || echo "tailscale: not installed") > ./audit/evidence/P7-tailscale.txt; '
        'echo "P7_DONE (external scan ACTIVE skipped)"'
    ),
    "P8": (
        'rm -f ./audit/raw/P8-semgrep-*.raw.json ./audit/raw/P8-targets.txt ./audit/raw/P8-excluded.json; : > ./audit/evidence/P8-coverage-gaps.txt; python3 -B ./tools/p8_exclude.py --projects-file ./audit/projects.txt --exclude-file ./audit/sast-exclude.txt || echo "p8_exclude_failed" >> ./audit/evidence/P8-coverage-gaps.txt; i=0; while read -r proj; do [ -d "$proj" ] || continue; i=$((i+1)); "$SEMGREP" scan --config "$RULES" --metrics off --disable-version-check --json --output "./audit/raw/P8-semgrep-${i}.raw.json" "$proj" >/dev/null 2>&1 || echo "semgrep_failed project=$proj" >> ./audit/evidence/P8-coverage-gaps.txt; done < ./audit/raw/P8-targets.txt; '
        'python3 -B ./tools/p8-cicd.py --projects-file ./audit/projects.txt --out ./audit/evidence/P8-cicd.json >/dev/null && '
        'python3 ./tools/p8-parse.py > ./audit/evidence/P8-sast-summary.tsv && echo "P8_DONE rows=$(wc -l < ./audit/evidence/P8-sast-summary.tsv)"'
    ),
    "P9": (
        'python3 ./tools/make-fixtures.py "$SYNTHETIC_FIXTURES" && '
        '' + GL + ' dir "$SYNTHETIC_FIXTURES" --redact --exit-code 0 --report-format json --report-path ./audit/raw/P9-synth-secrets.raw.json >/dev/null 2>&1 && '
        '"$SEMGREP" scan --no-git-ignore --config "$RULES" --metrics off --disable-version-check --json --output ./audit/raw/P9-synth-sast.raw.json "$SYNTHETIC_FIXTURES" >/dev/null 2>&1 && '
        '"$JQ" -n --slurpfile g ./audit/raw/P9-synth-secrets.raw.json --slurpfile s ./audit/raw/P9-synth-sast.raw.json "{secret_hits: (\\$g[0]|length), sast_hits: (\\$s[0].results|length), sast_scanned: (\\$s[0].paths.scanned|length)}" > ./audit/evidence/P9-synth-summary.json && '
        'cat ./audit/evidence/P9-synth-summary.json'
    ),
    "P10": (
        '(command -v tmutil >/dev/null && tmutil latestbackup 2>&1 || true; systemctl --user list-timers --all --no-pager 2>/dev/null | grep -Ei "backup|restic|borg|rsync|rclone" || true; '
        'systemctl list-timers --all --no-pager 2>/dev/null | grep -Ei "backup|restic|borg|rsync|rclone" || true) > ./audit/evidence/P10-backups.txt && '
        'python3 -B ./tools/p10-backup-reach.py --out ./audit/evidence/P10-backup-reach.json >/dev/null && '
        'echo "P10_DONE"'
    ),
    "D1": (
        'if command -v journalctl >/dev/null; then journalctl -u ssh -u sshd --since "24 hours ago" --no-pager > ./audit/raw/D1-ssh.log 2>&1; '
        'if grep -qiE "not seeing messages|-- No entries --" ./audit/raw/D1-ssh.log || [ ! -s ./audit/raw/D1-ssh.log ]; then echo "ssh_logs: not_checked (needs adm/systemd-journal or root)" > ./audit/evidence/D1-ssh-summary.txt; '
        'else grep -E "Accepted|Failed" ./audit/raw/D1-ssh.log | tail -n 30 > ./audit/evidence/D1-ssh-summary.txt; fi; '
        'else echo "ssh_logs: not_checked (no journalctl, e.g. macOS: read the unified log by hand)" > ./audit/evidence/D1-ssh-summary.txt; '
        'fi && (command -v python3 >/dev/null && [ -f ./tools/watch_ctl.py ] && python3 -B ./tools/watch_ctl.py status --workdir . --quiet || true) && cat ./audit/evidence/D1-ssh-summary.txt'
    ),
    "D2": (
        '([ -f ./audit/canaries.json ] && echo "registry: ./audit/canaries.json" || ([ -f ./audit/watch/canaries.json ] && echo "registry: ./audit/watch/canaries.json" || echo "no ./audit/canaries.json"); '
        'systemctl --user list-timers --all --no-pager 2>/dev/null | grep -Ei "canary|tripwire" || true; '
        'systemctl list-timers --all --no-pager 2>/dev/null | grep -Ei "canary|tripwire" || true) > ./audit/evidence/D2-canaries.txt && cat ./audit/evidence/D2-canaries.txt'
    ),
}

# Order used by the CLI and documented in agent-guide.md (0, P1-P10, then the D1/D2 read-only checks).
STEP_ORDER = ["0", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10", "D1", "D2"]
assert list(FIXED_STEPS) == STEP_ORDER
