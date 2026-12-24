# Open Defense at Home

A simple playbook to audit and protect your own developer setup (machines, accounts, AI agents, network, code) with open-source tools and open-weight models.

It has three parts, for two readers:

| File | For | What it is |
|---|---|---|
| [`human-guide.md`](human-guide.md) | You | The 10-minute guide: the risks, the plan, and the decisions that stay yours. Start here. |
| [`prompt.md`](prompt.md) | You, then your agent | The prompt to paste into your coding agent. It holds the safety rules. |
| [`agent-guide.md`](agent-guide.md) | Your agent | The detailed guide your agent follows: Prepare (P1-P10), During (D1-D4), After (A1-A3). |

Supporting material:

- `coverage.yaml` + `tools/coverage.py`: the coverage map of the whole perimeter and how each area's status is computed from evidence.
- `open_defense/`: the `open-defense` command line (`pyproject.toml`).
- `tools/`: deterministic helpers the agent guide calls (`setup.sh` installer for Linux and macOS, parsers that strip secret values, report builder, hourly watch, decoys, containment plan, forensic timeline, redaction).
- `tests/`: synthetic tests for those helpers. No real data. Run `python3 -m unittest discover -s tests -p 'test_*.py'` (the A3 test needs `gitleaks` on `PATH` or in `$GITLEAKS`).
- `docs/model-benchmark.md`: which open-weight models we measured for defensive tasks.
- `docs/providers-and-gpu-hosting.md`: how to run a large open model without sending your data to a third party.
- `eval/defensive-eval-tasks.jsonl`: the 20 synthetic defensive tasks used for the benchmark.

## Quick start

1. Read `human-guide.md` (10 minutes) and do the 60-second test.
2. Clone the pinned release into a private working folder on the machine you want to audit, and **verify it before running anything** (including `setup.sh`):
   ```bash
   git clone --branch v1.4.4 https://github.com/huggingface/open-defense && chmod 700 open-defense && cd open-defense
   sha256sum MANIFEST.sha256      # must equal the SHA-256 written in prompt.md and on the release page
   sha256sum -c MANIFEST.sha256   # every file must say OK (macOS: shasum -a 256 ...)
   ```
   If either check differs, stop and run nothing from the folder.
3. Run `./tools/setup.sh` (Linux x86_64/arm64 or macOS arm64/x86_64) to install and checksum-verify the 5 pinned open-source tools into `./bin/` (including hash-locked `Semgrep` via `tools/semgrep-requirements.txt`) and the offline OSV databases into `./osv-db/` (~500 MB disk).
   - **Tested platforms:** `Linux x86_64` (Debian) has been tested end-to-end (two live Pass-1 audits + full synthetic test suite). `Linux arm64` and `macOS arm64/x86_64` use verified GitHub release asset names and hash-locked Python requirements, but a live end-to-end macOS run is still pending.
   - **Optional local model:** pass `./tools/setup.sh --with-local-model` to also install `llama.cpp` (`b13331`). You only need a local model if you want an LLM to summarize raw-adjacent logs (`D1`/`A1`); the deterministic audit runs without one. Hardware: 8 GB RAM for an 8B Q4 summarizer (~5 GB disk), 16 GB RAM for `gpt-oss-20b` (~12 GB), 32 GB for `Qwen3.6-35B-A3B` (~22 GB).
4. Paste the block from `prompt.md` into your coding agent (Claude Code, Codex, or a local model via `tools/open-auditor.py`) and answer its questions.
5. Read `./audit/REPORT.md`, then answer `go <id>` for each fix you want.

The first pass is read-only. Nothing changes on your machines until you say `go`.

## Command line (preview, no model needed)

```bash
uvx --from git+https://github.com/huggingface/open-defense@v1.4.4 open-defense audit --workdir ~/open-defense-audit
open-defense coverage --workdir ~/open-defense-audit
open-defense fix list --workdir ~/open-defense-audit
open-defense watch install --workdir ~/open-defense-audit                                    # dry-run; add --go to install
open-defense test neighbour --target <owned-ip> --ports 22,80 --workdir ~/open-defense-audit   # dry-run; add --go to probe
open-defense test repo --action run --sandbox <dir> --workdir ~/open-defense-audit -- <agent command>   # dry-run; add --go
```

`audit` installs the pinned tools into the workdir (or `--tools-dir`), reuses them on later runs only if their recorded SHA-256 still match, runs the fixed read-only steps of `tools/pass1_steps.py` (0, P1-P10, D1, D2) with no model, and writes `audit/REPORT.md`. The report opens with the **coverage table** from [`coverage.yaml`](coverage.yaml): 13 areas, each `COMPLETE`, `PARTIAL`, `NOT_CHECKED` or `NEEDS_HUMAN`, plus what is out of scope. Missing or unreadable evidence is `NOT_CHECKED`, never `COMPLETE`, and `COMPLETE` means the check looked, not that the area is safe. `fix` drives the one-by-one closure loop (`go <ID>`), `watch` installs and checks the periodic D1/D2 drift watch (`install|status|remove|run`, systemd user timer or macOS launchd), and `test` runs the optional active self-tests (`neighbour`, `repo`, `app`, each requiring `--go`). `test repo --action run` runs your coding agent on a booby-trapped repository inside bubblewrap (Linux) or sandbox-exec (macOS), after a blocking pre-test, with network only through a logging allowlist proxy; without a supported sandbox it refuses to run. `test app` calls a finding `CONFIRMED` only after re-checking it itself (PoC replay in its sandbox against the loopback copy, or a GET of the open door); results are `NOT_FOUND` when nothing is confirmed, never `SAFE`. For coding agents, [`skills/open-defense/SKILL.md`](skills/open-defense/SKILL.md) explains how to run it and report it.

## Maintainers: cutting a release

`MANIFEST.sha256` lists the SHA-256 of every tracked file except `prompt.md`, `MANIFEST.sha256` and `.github/`. After any change: regenerate it with `git ls-files | grep -vE '^(prompt\.md|MANIFEST\.sha256|\.github/)' | xargs sha256sum > MANIFEST.sha256`, write `sha256sum MANIFEST.sha256` into `prompt.md`, then tag the commit and update the tag name in `prompt.md` and here.

## Scope

Use it only on machines and accounts you own, or on training targets built for that purpose.

## Licence

Apache-2.0. See [`LICENSE`](LICENSE).
