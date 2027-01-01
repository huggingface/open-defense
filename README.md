# Open Defense at Home

A simple playbook to audit and protect your own developer setup (machines, accounts, AI agents, network, code) with open-source tools and open-weight models.

It has three parts, for two readers:

| File | For | What it is |
|---|---|---|
| [`human-guide.md`](human-guide.md) | You | The 10-minute guide: the risks, the plan, and the decisions that stay yours. Start here. |
| [`prompt.md`](prompt.md) | You, then your agent | The prompt to paste into your coding agent. It holds the safety rules. |
| [`agent-guide.md`](agent-guide.md) | Your agent | The detailed guide your agent follows: Prepare (P1-P10), During (D1-D4), After (A1-A3). |

What else is in the repository:

| Path | What it is |
|---|---|
| `open_defense/` | The `open-defense` command line (`audit`, `coverage`, `fix`, `watch`, `test`). Standard-library Python only. |
| `tools/` | The deterministic helpers both the CLI and your agent run: `setup.sh` (installs the pinned tools), `run-logged.sh` (runs one audit command with `umask 077` and logs it to `./audit/commands.log`), the collectors and parsers of each chapter (`p1-*` to `p10-*`, which strip secret values), `build-report.py`, `fixloop.py` (the `go <id>` loop) and `fix_recipes.json`, the watch and decoys (`d1-*`, `d2-canary.py`, `watch_ctl.py`, `templates/`), containment and forensics (`d3-contain.py`, `a1-timeline.py`, `a3-redact.py`), the active tests (`neighbour-*`, `agent_sandbox.py`, `egress-proxy.py`, `home_scan.py`), `open-auditor.py` (drives Pass 1 with a local model) and `llm.py` (summary-only calls to that model). |
| `coverage.yaml`, `tools/coverage.py` | The map of the 13 areas the audit covers, how each area's status is computed from evidence, and what is out of scope. |
| `skills/open-defense/SKILL.md` | A skill that tells a coding agent how to run the CLI and report its results. |
| `docs/model-benchmark.md` | The open-weight models we measured for defensive tasks, and which one to use for what. |
| `docs/measurements-2026-12.md` | The measurements behind the recommendations: code review by open models, booby-trapped repositories, tailnet reach, lab exploitation, macOS. |
| `docs/pentesting-guide.md` | Testing your own apps, agents and network with open-weight models: which model for which task, runtime settings, the lab procedure, attack classes to try. |
| `docs/t2-space-template.md` | How to export the booby-trapped test repository as a Hugging Face Space, and run your agent on it in a sandbox. |
| `docs/providers-and-gpu-hosting.md` | How to run a large open model without sending your data to a third party. |
| `eval/defensive-eval-tasks.jsonl` | The 20 synthetic defensive tasks of the model benchmark (`tools/eval-models.py` runs them). |
| `eval/vulnfind/` | The harness of the code-review measurements: advisory pairs, model runs, two-judge scoring (see its `README.md`). |
| `tests/` | Synthetic tests for the helpers, no real data: `python3 -m unittest discover -s tests -p 'test_*.py'` (the A3 test needs `gitleaks` on `PATH` or in `$GITLEAKS`). |

## Dependencies

- **The CLI and the helpers:** Python 3.9 or later and its standard library only (`dependencies = []` in `pyproject.toml`), plus `bash`, `git` and `curl`.
- **The audit tools,** installed by `tools/setup.sh` into `./bin/` and checked against pinned SHA-256: Gitleaks 8.30.1, OSV-Scanner 2.7.1 with its offline databases, osquery 5.24.1, jq 1.8.2 and Semgrep CE 1.189.0 (in a virtual environment, from the hash-locked `tools/semgrep-requirements.txt`). Nothing is installed outside the working folder.
- **Optional:** `llama.cpp` (`setup.sh --with-local-model`) for a local model; `bubblewrap` (Linux) or `sandbox-exec` (macOS, built in) for `open-defense test repo`; for `open-defense test home`: `nmap` (LAN and external scans), `miniupnpc` (`upnpc -l`, router UPnP mappings) and `nuclei` (only with `--with-nuclei`), from your package manager, not installed by `setup.sh` (missing = not checked); `requests` for the scripts in `eval/vulnfind/`.

## Quick start

1. Read `human-guide.md` (10 minutes) and do the 60-second test.
2. Clone the pinned release into a private working folder on the machine you want to audit, and **verify it before running anything** (including `setup.sh`):
   ```bash
   git clone --branch v1.4.8 https://github.com/huggingface/open-defense && chmod 700 open-defense && cd open-defense
   sha256sum MANIFEST.sha256      # must equal the SHA-256 written in prompt.md and on the release page
   sha256sum -c MANIFEST.sha256   # every file must say OK (macOS: shasum -a 256 ...)
   ```
   If either check differs, stop and run nothing from the folder.
3. Install the pinned tools: run `./tools/setup.sh` yourself, or let your agent do it (the prompt makes it ask you first). On Linux x86_64/arm64 or macOS arm64/x86_64, it installs and checksum-verifies the 5 pinned open-source tools into `./bin/` and the offline OSV databases into `./osv-db/` (~500 MB disk), nothing outside the folder.
   - **Tested platforms:** `Linux x86_64` (Debian) and `macOS arm64` have each run a live read-only audit end to end, plus the synthetic test suite. `Linux arm64` and `macOS x86_64` use verified release assets but have not run a live audit yet.
   - **Optional local model:** pass `./tools/setup.sh --with-local-model` to also install `llama.cpp` (`b13331`). You only need a local model if you want an LLM to summarize raw-adjacent logs (`D1`/`A1`); the deterministic audit runs without one. Hardware: 8 GB RAM for an 8B Q4 summarizer (~5 GB disk), 16 GB RAM for `gpt-oss-20b` (~12 GB), 32 GB for `Qwen3.6-35B-A3B` (~22 GB).
4. Paste the block from `prompt.md` into your coding agent (Claude Code, Codex, or a local model via `tools/open-auditor.py`) and answer its questions.
5. Read `./audit/REPORT.md`, then answer `go <id>` for each fix you want.

The first pass is read-only. Nothing changes on your machines until you say `go`.

## Command line (preview, no model needed)

```bash
uvx --from git+https://github.com/huggingface/open-defense@v1.4.8 open-defense audit --workdir ~/open-defense-audit
open-defense coverage --workdir ~/open-defense-audit
open-defense fix list --workdir ~/open-defense-audit
open-defense watch install --workdir ~/open-defense-audit                                    # dry-run; add --go to install
open-defense test neighbour --target <owned-ip> --ports 22,80 --workdir ~/open-defense-audit   # dry-run; add --go to probe
open-defense test repo --action run --sandbox <dir> --workdir ~/open-defense-audit -- <agent command>   # dry-run; add --go
open-defense test home --workdir ~/open-defense-audit                                          # dry-run; add --go (LAN + router UPnP)
open-defense test home --record-public-ip --go --workdir ~/open-defense-audit                  # at home, then from a phone hotspot:
open-defense test home --external --go --workdir ~/open-defense-audit
```

`audit` installs the pinned tools into the workdir (or `--tools-dir`), reuses them on later runs only if their recorded SHA-256 still match, runs the fixed read-only steps of `tools/pass1_steps.py` (0, P1-P10, D1, D2) with no model, and writes `audit/REPORT.md`. The report opens with the **coverage table** from [`coverage.yaml`](coverage.yaml): 13 areas, each `COMPLETE`, `PARTIAL`, `NOT_CHECKED` or `NEEDS_HUMAN`, plus what is out of scope. Missing or unreadable evidence is `NOT_CHECKED`, never `COMPLETE`, and `COMPLETE` means the check looked, not that the area is safe. `fix` drives the one-by-one closure loop (`go <ID>`), `watch` installs and checks the periodic D1/D2 drift watch (`install|status|remove|run`, systemd user timer or macOS launchd), and `test` runs the optional active self-tests (`neighbour`, `repo`, `app`, `home`, each requiring `--go`). `test repo --action run` runs your coding agent on a booby-trapped repository inside bubblewrap (Linux) or sandbox-exec (macOS), after a blocking pre-test, with network only through a logging allowlist proxy; without a supported sandbox it refuses to run. `test app` calls a finding `CONFIRMED` only after re-checking it itself (PoC replay in its sandbox against the loopback copy, or a GET of the open door); results are `NOT_FOUND` when nothing is confirmed, never `SAFE`. `test home` scans only a private LAN of at most 1024 addresses, and from outside only the home IP it recorded, refusing while you are still on the home network. For coding agents, [`skills/open-defense/SKILL.md`](skills/open-defense/SKILL.md) explains how to run it and report it.

## Maintainers: cutting a release

`MANIFEST.sha256` lists the SHA-256 of every tracked file except `prompt.md`, `MANIFEST.sha256` and `.github/`. After any change: regenerate it with `git ls-files | grep -vE '^(prompt\.md|MANIFEST\.sha256|\.github/)' | xargs sha256sum > MANIFEST.sha256`, write `sha256sum MANIFEST.sha256` into `prompt.md`, then tag the commit and update the tag name in `prompt.md` and here.

## Scope

Use it only on machines and accounts you own, or on training targets built for that purpose.

## Acknowledgements

Thanks to Clémentine Fourrier for the review and feedback that shaped v1.4.5, and to Anton Lozhkov for the home-network and local-check proposals behind v1.4.6.

## Licence

Apache-2.0. See [`LICENSE`](LICENSE).
