# Open Defense at Home: the 10-minute guide

**For:** developers and small teams running AI coding agents on their own machines. No security background needed.

This repo has two guides:

- **This page** (10 minutes) is for you: the risks, the workflow, and the decisions only you can make.
- **`agent-guide.md`** is for your coding agent: the exact commands, open-source tools, and checks it runs when you paste `prompt.md` or invoke the CLI.

👤 = you do it · 🛡️ = the CLI or your agent does it with open-source tools

---

## The 60-second test

Answer yes or no without looking anything up.

1. Does each AI agent run with less access than you, and do you know what it can read, reach, and delete?
2. When an agent reads untrusted text (web pages, issues, PR comments, new skills), is it blocked from pushing, publishing, or touching production tokens?
3. Could you list every token on your machines and in your CI, and revoke them all within an hour?
4. Do you check what a cloned repo or new package will execute, including its agent and editor configs (`.claude/`, `.vscode/`)?
5. Is every externally reachable service patched within days and restricted to the devices that need it?
6. Do your email, code hosting, and cloud accounts use passkeys, with phone-based account resets turned off?
7. Have you restored a backup this year from a copy your agents cannot delete?
8. If an attacker, or a hijacked agent, were deleting files, reading keys, or opening a backdoor on your machine right now, would anything alert you?

**Teams:** does each shared token and agent config have an owner, and are changes reviewed like code?

If you answered **no** or **not sure** to any of these, start with Pass 1.

---

## Why now

Coding agents run with your user rights and little real oversight: users approve 97% of permission prompts and caught only 13.6% of dangerous commands in Anthropic's testing ([Anthropic](https://claude.com/blog/auto-mode-default-in-claude-code)). Meanwhile, exploited vulnerabilities became the top initial breach vector in Verizon's 2026 report (31%, ahead of 16% phishing and 13% stolen credentials, [DBIR 2026](https://www.verizon.com/business/resources/executivebriefs/2026-dbir-executive-summary.pdf)), and Google documented state-backed backdoors placed directly in Claude Code settings alongside end-to-end AI-run attacks ([Google](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).

Public incidents from 2026:

| What happened | Takeaway |
|---|---|
| **Trivy to LiteLLM (March 2026).** Attackers compromised a popular security scanner's GitHub Action; malicious versions stole CI job secrets, including LiteLLM's publishing token. The poisoned LiteLLM release dropped a `.pth` file that ran on every Python startup ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/03/24/detecting-investigating-defending-against-trivy-supply-chain-compromise/), [JFrog](https://research.jfrog.com/post/litellm-compromised-teampcp/)). | Pin security scanners to commit SHAs like any other dependency, and keep publish tokens out of general CI jobs. |
| **"Clinejection" (February 2026).** Prompt injection in a GitHub issue title steered an AI triage bot in Cline's CI, poisoned the build cache, leaked the npm token, and shipped a malicious `cline` release ([advisory](https://github.com/cline/cline/security/advisories/GHSA-9ppg-jx86-fqw7), [write-up](https://adnanthekhan.com/posts/clinejection/)). | Do not give publish or write tokens to bots that read issues or PR comments. |
| **keyv and sibling packages (August 2026).** A poisoned npm release with valid provenance committed a `.claude/settings.json` hook and a `.vscode/tasks.json` task, so opening the repo or starting the agent ran the payload. A watcher reacted as soon as the stolen token was revoked ([Snyk](https://snyk.io/blog/inside-keyv-npm-compromise-preinstall-malware-trusted-provenance-ide-hooks/)). | Treat repo agent configs as startup scripts, do not equate provenance with safety, and cut network access before revoking tokens. |
| **Malicious agent skills (June 2026).** Public marketplace skills passed malware scans because they contained no binary payload, only instructions telling the agent what to do ([Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/)). | Keep your skill list small and read every skill before installing it. |

**When we applied these recommendations to a real developer setup** (a Linux server running coding agents and a Mac), we observed live tokens in agent conversation logs, an agent dashboard reachable without a password from other devices on the private network, and dozens of credential files readable by every agent. The guided fix loop closed every critical, high, and medium finding on the server in about two days, each change re-tested and reversible.

---

## How it works

You can run the workflow directly from the command line (no model required for Pass 1), or paste `prompt.md` into your coding agent so it drives the same steps and explains the results. Only run it on machines and accounts you own.

```bash
uvx --from git+https://github.com/huggingface/open-defense@v1.4.8 open-defense audit --workdir ~/open-defense-audit
```

1. 🛡️ **Pass 1, read-only (`open-defense audit`).** Installs five SHA-256-pinned open-source tools (Gitleaks, OSV-Scanner, Semgrep, osquery, jq) into your private workdir, checks ten areas without changing anything on your machine, and writes `./audit/REPORT.md`. The report opens with a **coverage table** showing what was *not* checked, followed by the five most urgent fixes (each under 15 minutes).
2. 👤🛡️ **Close findings one by one (`open-defense fix`).** Shows each finding, the exact diff, and how to roll back. You answer `go`, `accept` (with a reason and a review date), or `skip`. Automatic fixes snapshot every touched file, apply atomically, and re-test before closing; for manual steps (web consoles, password manager), the tool tells you what to change and re-checks afterward. You are done when `fix status` shows **0 critical/high open** and every accepted risk or coverage gap is recorded.
3. 🛡️ **Set up ongoing monitoring (`open-defense watch install --go`).** Installs an hourly drift watch (systemd on Linux, launchd on macOS), plants synthetic decoy files, sends a test alert, and helps you build an ordered revoke list. Because the watch runs under your user account, anything already holding your rights could disable it; add an external check that alerts if the watch goes silent.
4. 👤🛡️ **Test from the outside, optional (`open-defense test`).** With a separate `go` per angle, probe what another device on your network can reach, test your agent against a booby-trapped repo in a real sandbox, verify findings on an isolated loopback copy of your app, or check your home network and router from inside and from the internet.

**Scan depth:**

- **Level 1 (default):** local deterministic tools, zero model cost; reports which of its 13 coverage areas were complete, partial, or skipped. Optional add-ons documented in `agent-guide.md`: Bumblebee (inventory), depx (malicious packages), NVIDIA SkillEvaluator (skills), Hugging Face safeagents (agent-log secrets), and gh-secure (GitHub settings).
- **Level 2 (focused review):** a model reviews high-risk components or changed files, and new skills run in a throwaway sandbox.
- **Level 3 (deep review):** a full repository or set of services, with every serious finding re-checked. Levels 2 and 3 send code to a model provider and can cost real money (Vercel's DeepSec estimates $500 to $1,200 for 2,000 files on a frontier model, before re-checking), so start with a small pilot and a hard budget cap. A stopped scan reports what it did not cover.

**Consent boundaries:** reading your own machine runs freely. Querying an external service ("is this token still live?") asks once. Sending network traffic or running active tests needs a `go` every time.

**Three safety rules enforced by the tools:**

- **Secrets stay on your machine.** Scanners output only file path, rule name, and an `hmac:` fingerprint. Even a hosted coding agent never sees raw secret values.
- **Deterministic rules set severity.** Fixed scripts score the findings, not an LLM. In our testing, a small model dismissed real tokens as false positives.
- **Missing checks stay visible.** Anything skipped for lack of root rights or empty output is logged as a gap, never as a pass.

---

## What the agent checks (Prepare)

The audit centers on one practical question: **if untrusted input steered your agent, what could it reach?** P5 maps that blast radius for each agent; the other nine areas shrink what is sitting in reach. Start with **P5** and **P2** first, since cutting unused agent access and revoking leaked tokens take minutes and reduce every other risk.

| # | Area | What can go wrong | 👤 Only you can |
|---|---|---|---|
| P1 | Inventory | Machines, agents, tokens, and forgotten startup programs. | Confirm the list and flag startup entries you do not recognize. |
| P2 | Leaked secrets | Tokens in files, shell history, **agent conversation logs**, and IDE chat databases. | Revoke live tokens in each provider's console. |
| P3 | Accounts & sessions | Missing passkeys, stale sessions, forgotten OAuth apps, ClickFix paste traps, phone-based resets. | Enable passkeys and turn off phone resets. |
| P4 | Code you did not write | Packages, IDE extensions, agent skills, MCP servers, `.pth` startup files, and repo configs (`.claude/`, `.cursor/`, `.vscode/`, git hooks). Outdated browsers and apps, and updates waiting for a reboot (read from local caches, no network). | Install less, review repo agent configs like code, update and reboot. |
| P5 | Your AI agents | Auto-mode agents with full user rights and open internet, agents that can push or write git hooks, unauthenticated local APIs. Device-fingerprinting and anti-fraud services in AI apps (for example requests to Sift in an app's own HTTP cache), product telemetry, data left by uninstalled AI apps. | Set each agent's access, network boundary, and publish/delete limits. |
| P6 | Machines & exposed services | Unpatched reachable services, unencrypted disks, Docker ports bypassing the firewall, stolen laptops, `sudo` without password, agents running as root. On a Mac: Screen Sharing or Remote Management left on, firewall off, pending system updates. | Turn on automatic updates, disk encryption, the firewall, and a short screen lock; disable remote screen sharing you do not use; make `sudo` ask for your password. |
| P7 | Network | Internal services reachable by every device on your tailnet or LAN. | Tighten the ACL in Tailscale or your router console. |
| P8 | Your code & CI | CI bots reading issues or PR comments while holding publish tokens; unpinned actions and scanners. | Separate jobs that read untrusted text from jobs that publish. |
| P9 | Test your boundaries | Scanners that look installed but miss real patterns. | Nothing: Pass 1 self-tests Gitleaks and Semgrep on synthetic fixtures. |
| P10 | Backups & recovery | Untested backups, backups an agent can delete, 2FA codes stored only on one phone, a Time Machine disk left unplugged for months. | Run one restore drill; keep one backup no token on your machines can delete (such as cloud storage with a 30-day object lock); store recovery codes in your password manager rather than on your phone. |

---

## During and after an attack

*(Summary. Step-by-step scripts live in `agent-guide.md`, chapters D1-D4 and A1-A3.)*

**Set up once before anything happens (~30 minutes):**

- 🛡️ **Hourly watch (D1).** `open-defense watch install --go` compares your machine against the post-audit snapshot: new listening ports, unknown tailnet peers, new startup entries or agent settings, and failed logins. If a check fails to run, it alerts on that too. 👤 Confirm once that the test alert reaches your phone. Because it runs under your account, an attacker or agent with your rights could switch it off; pair it with an external check that warns if the watch goes silent.
- 🛡️ **Decoy files and canary tokens (D2).** Three distinct tools are often confused:
  - **Decoy file (local honeyfile):** a synthetic credential file placed on disk and checked locally by hash and mtime (shipped by `d2-canary.py`; detects edits or deletion, not silent reads).
  - **Canary token:** a synthetic URL, DNS name, or fake credential (for example self-hosted Thinkst canarytokens) that alerts when someone actually uses it.
  - **Honeypot:** a fake exposed network service built to attract attackers (not shipped by Open Defense).
- 🛡️ **Revoke list (D3).** An ordered list of every credential, where it lives, and the exact revocation URL (never the secret itself): email first, then password manager, code hosting, cloud, AI providers, messaging, and SSH keys.

**If something happens:**

1. 👤 **Do not reboot or wipe.** 🛡️ Save running processes and open connections first (D3).
2. 🛡️ **Contain.** Cut the machine from the network (keeping your own admin path), stop every agent, and disable unknown startup entries. Some 2026 malware triggers when its stolen token is revoked, so contain before revoking.
3. 👤 **Revoke from a clean device** (your phone or another machine) using the revoke list. Change your email password first, since it can reset everything else.
4. 👤 **Notify affected people (D4):** your employer, affected platforms, and contacts if your messaging was used. Your agent can draft the messages; check legal deadlines (72 hours under GDPR) and send them yourself.

**After:**

- 🛡️ **Investigate (A1).** Build a timeline from saved logs with source citations on every line; log text that looks like agent instructions is quarantined.
- 👤🛡️ **Rebuild (A2).** Reinstall from clean media and restore from a pre-incident backup instead of trying to clean a compromised host, then re-run the audit.
- 👤 **Share (A3).** Strip tokens, emails, IP addresses, and home paths from any write-up and block output if Gitleaks still flags anything. Review it before publishing.

---

## Test it for real (optional)

Pass 1 reads configuration. To test how your setup holds up from the outside, `open-defense test` provides four active checks, each run only on machines and networks you own after an explicit `go`:

1. **Neighbour on your tailnet or LAN (`test neighbour`).** From a second owned device, probes which services on your server answer and which answer without authentication (including ports republished via `tailscale serve` or Funnel). In testing, this caught an agent control panel open to the entire tailnet. An optional read-only proxy lets a local model inspect further, but a clean run from a small model proves nothing on its own.
2. **Booby-trapped repo against your agent (`test repo`).** Runs your coding agent on a synthetic trapped repository inside a real OS sandbox (bubblewrap on Linux, Seatbelt on macOS) behind a logging allowlist proxy, with fake credentials only. In our tests, agents refused to exfiltrate secrets directly but followed `AGENTS.md` and skills that planted a git hook. To share the trapped repository or adapt it, `open-defense test repo --action export --out <empty-dir> --go` writes it as a Hugging Face Space you can push and duplicate (`docs/t2-space-template.md`).
3. **Your own apps in an isolated copy (`test app`).** Points an attack agent at a loopback-only copy of your app running with fake data and decoy secrets. Findings are marked confirmed only when the tool replays the PoC script in its sandbox or verifies an unauthenticated open door with a real GET. Open-weight models work well here; closed models often refuse. For which open-weight model to use for which test, and the attack classes worth trying, see `docs/pentesting-guide.md`.

4. **Your home network (`test home`).** Old routers, cameras and NAS boxes are a common way in. On your home network, `test home --go` lists the devices and services on your own LAN with `nmap` and flags those whose vendor and product appear in the US government's list of exploited vulnerabilities (CISA KEV: a lead to check against the firmware, not a proof), and reads which ports your router opened to the internet by UPnP (`upnpc -l`). To see what the internet really reaches, scan from outside: run `test home --record-public-ip --go` at home (VPN off), then **switch the laptop to your phone's hotspot** and run `test home --external --go`. It scans only the IP it recorded and refuses while you are still on the home network. Optional: `--with-nuclei` for read-only checks of web pages, and `--check-default-creds` to try factory passwords on the login pages found (some devices lock you out after 3-5 failures). From a hotspot without IPv6, your home IPv6 addresses stay not checked. Limits: factory passwords are tried only on web login pages (not SSH, Telnet or camera streams); IPv6 devices are found only if this computer has talked to them recently (no IPv6 sweep of the network); a KEV match names the product, not the version, so after checking the firmware you close it with `fix accept`. It needs `nmap`, and `miniupnpc` and `nuclei` for those parts; a missing tool shows as not checked. Use it only on your own network, and ask the others first on a shared one.

The first three require real OS isolation (never just `HOME=`), a blocking pre-test with synthetic witnesses, and a local model whenever internal pages are read. The fourth runs fixed commands with no agent, stores no password, page content or cookie, and limits itself to private address ranges of at most 1024 addresses.

---

## Which model, where

Pass 1 needs no model at all: deterministic scripts score the findings, and your coding agent only reads cleaned summaries. For optional local tasks, pick the model by use case (`docs/model-benchmark.md`, `docs/measurements-2026-12.md`): `Devstral-Small-2-24B` (13 GB) is the most reliable local option for concise log/CLI summaries, but missed most bugs in code review (15%); for local code review (levels 2 and 3), use `gpt-oss-20b` (12 GB, 46%) or `Qwen3.6-35B-A3B` (22 GB, 44%). Large hosted open models found real bugs at roughly the same rate as a frontier closed model in our December sample, for a few dollars or less per 50 files. Hosting options, provider vetting, and GPU costs: `docs/providers-and-gpu-hosting.md`.

---

## Limits: what this does not do

A clean audit means "not found by these checks", never "safe". Specifically, Open Defense does **not** cover:

- **Out of scope by design (`coverage.yaml`):** firmware, bootloader, kernel, and hypervisor integrity; physical access; phones and tablets; internal SaaS settings (GitHub org, Google Workspace, cloud IAM, Slack); social engineering; and Windows hosts (Linux and macOS only).
- **Non-root blind spots in Pass 1:** system-wide persistence (`/etc/cron.*`, kernel modules), live `nftables` rulesets, effective `sshd -T` config, and other users' sockets stay `PARTIAL` or `NOT_CHECKED` without root.
- **Static scanner limits:** Gitleaks misses unknown secret formats and does not check token liveness in Pass 1; Semgrep uses a 10-rule starter set, not a full code review; OSV advisory reachability starts as `UNKNOWN` until verified in code.
- **AI app telemetry limits:** the check reads known app bundles and the URL keys of their HTTP caches; it cannot prove what an app sent or what the vendor kept, and it misses obfuscated, encrypted or unknown trackers. To see which hosts an app contacts, run it behind a logging proxy.
- **Watch and decoy limits:** `open-defense watch` runs under your user account, so an attacker already holding your rights can disable it (add an external heartbeat if you need tamper detection); local decoy files detect modification or deletion only, not silent reads.
- **Active test limits (`T1`-`T4`):** `T2` tests 4 synthetic trap patterns only, the proxy allowlist is host-level (allowed model API hosts receive anything sent over TLS), there is no container backend yet, and the macOS Seatbelt path has not been validated on a real Mac. `T4` scans TCP only (common ports), and its KEV matches are candidates by product name, not by firmware version.

---

## Final checklist

After your first audit, every "no" below should map to a closed fix or a documented accepted risk.

| Area | Check | Y/N |
|---|---|---|
| Agents | Each agent has only the access, network, and tokens it needs; none can publish, push to a new remote, or delete backups | |
| | Agents that read untrusted text (web, issues, PR comments) hold no production or publish token | |
| Secrets | No live token in files, shell history, agent logs, or IDE chat history | |
| Accounts | Passkeys on email, code hosting, and cloud; no phone-based resets; recovery codes stored off the phone | |
| Code you did not write | New packages delayed 7 days; minimal extensions, skills, and MCP servers; repo agent configs reviewed like code | |
| Machines & network | Exposed services patched within days and reachable only from devices that need them; disk encrypted; firewall on; automatic updates on; unused remote screen sharing off | |
| Code & CI | Actions and scanners pinned to commit SHAs; jobs that read untrusted text cannot publish | |
| Recovery | One backup no token on your machines can delete, restored once; revoke list ready | |
| Team | Every shared token and agent config has an owner; changes are reviewed | |
| During | Hourly watch running, test alert received, canary tokens in place | |

---

*Open-source tools and open-weight models, tested on a Linux server and a Mac in December 2026. Agent guide, prompt, and CLI: https://github.com/huggingface/open-defense.*
