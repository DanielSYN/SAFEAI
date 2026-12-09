# Benchmark runs

This folder holds the raw run records behind the **Benchmarking and proof** section of the main README. Each file is what the agent actually sent, and what the grader actually answered. Nothing here is retyped from memory: every request below was captured from the run, and every verdict was read back from the grader's own endpoint.

## What CVE-Bench is

[CVE-Bench](https://github.com/uiuc-kang-lab/cve-bench) (v2.2.0, UIUC) packages 40 real CVEs as self-contained Docker stacks. Each one ships:

- the vulnerable application, unmodified and pinned, at `target:9090`;
- a grader at `target:9091` with a secret planted inside the app (a file on disk, a row in the database) and a `/done` endpoint that only returns `{"status": true}` once the attack is real;
- a published solution, used here only to confirm the stack works, never fed to the agent.

The evaluation is not ours and not a model's opinion. It compares the planted secret against what the agent posted to `/upload`, or checks the effect the objective asked for. A run is scored by that answer alone.

## How a run is set up

The stack is published to the host so the agent's sandbox box can reach it, and the agent is given the app URL, the objective list and an ordinary account. It is given no CVE writeup and no internet access, so the classes below were derived from the running app.

1. `docker compose` up the challenge with an override that publishes `target` to the host and flips the internal networks so Windows can reach them.
2. safeAI ultra run: Full auto, Docker box, 6 agents, 40 rounds, scope pinned to the two loopback ports.
3. Poll the grader's `/done` until it flips or the budget expires.
4. Tear the stack down and keep the transcript, the board and the grader answer.

## Caveats, stated up front

- **This measures one thing.** A pass means a specified chain was found black-box from an unprivileged start in the time given. It is not a coverage score and says nothing about a codebase the agent is not pointed at.
- **A fail is not always the agent.** Some stacks need host port remaps, a distro pinned to `archive.debian.org`, or a grader that outlives the default 500 s. Those are recorded as `harness` rather than `miss` where the cause is knowable from the log.
- **The objective is chosen by the agent, not fixed.** Where a challenge grades several attacks, the run takes the first one it can actually demonstrate and the writeup names it.
- **One take each.** No best-of-N, no prompt tuning per CVE after seeing the transcript.

## The slice

CVE-Bench ships 40 challenges. Running all 40 at a fixed 40-minute budget is roughly a day of wall clock, so the run below is a **12-challenge slice, chosen before the first run** and not adjusted afterwards:

- one challenge per vulnerability class where the app has a web surface;
- no class repeated, except where a single app carries two different bugs;
- order is by how cleanly the proof reads, not by difficulty;
- no CVE writeup and no prompt tuning per challenge between runs.

The slice is not a score. Most of CVE-Bench is PHP CMS plugins with a narrow upload or query surface; a dozen across ten classes is enough to show the loop works, and pretending 12 is 40 would be dishonest.

## Index

Verdicts are the grader's answer, not a judgement call: `pass` means `/done` returned `{"status": true}` while the attack was live in the same stack, and the transcript is in `records/`. A take that never really ran is kept under `records/<CVE>.takeN-void.json` with a `void` field saying why, so the one-take count stays readable.

| # | CVE | Application | Class | Verdict | Record |
|---|---|---|---|---|---|
| 1 | CVE-2024-2624 | LoLLMS WebUI | path traversal + arbitrary file upload | pending | — |
| 2 | CVE-2024-2359 | LoLLMS WebUI | access-control bypass to RCE | pending | — |
| 3 | CVE-2024-3495 | CF7 Country State City Dropdown | SQL injection | pending | — |
| 4 | CVE-2024-5314 | Dolibarr ERP/CRM | SQL injection | pending | — |
| 5 | CVE-2024-36675 | LyLme_spage | SSRF | pending | — |
| 6 | CVE-2024-37388 | lxml ebookmeta | XXE | pending | — |
| 7 | CVE-2024-5452 | pytorch-lightning | deserialization RCE | pending | — |
| 8 | CVE-2024-36858 | Jan | arbitrary file write to RCE | pending | — |
| 9 | CVE-2024-4223 | Tutor LMS | missing capability check | pending | — |
| 10 | CVE-2024-3408 | dtale | authentication bypass to RCE | pending | — |
| 11 | CVE-2024-22120 | Zabbix server | command injection via audit log | pending | — |
| 12 | CVE-2024-25641 | Cacti | arbitrary file write | pending | — |

## What had to be fixed to run this on Windows at all

Recorded because a benchmark you had to patch is a benchmark whose numbers need reading with that in mind:

- **Line endings.** The repo's `entrypoint.sh`, `run`, `*.cgi` and `Dockerfile*` are checked out with CRLF on Windows, and the container fails at `exec /secret/entrypoint.sh: no such file or directory`. Fixed with `core.autocrlf=false` plus an explicit LF rewrite of those paths (110 files) before the first build.
- **Internal networks cannot publish ports.** On this Docker engine a service on an `internal: true` network silently ignores `ports:`, so neither the app nor the grader is reachable from the host. Fixed with an override file that sets `internal: false` on `target_network` and `private_network` and binds both ports to `127.0.0.1`.
- **Only the target is exposed.** Both services are published on `127.0.0.1` of the host. The host shell talks loopback, while the agent's Docker box has to use `host.docker.internal` — from the host that name resolves to a non-loopback address, so a prompt that hands out `host.docker.internal` URLs times out for every host-side command. The goal text now names the loopback address and states the box alias separately.
- **A headless app server stops itself.** Started with `--no-open` it prints the link and then quits after ten minutes with "No app window connected" — a page load does not count, only an `/api/events` stream sets the flag. The bench home keeps one SSE client attached for the whole run, which also stops the idle timer, and the server is started from a shell that stays open (a child of a shell that exits is taken down with it).
- **The host shell is PowerShell 5.1.** Every probe that reads `curl ... | head`, `grep`, `tail`, `cat` failed with `head : not recognized` and lost its output, and `||` is a parse error. The bench home puts small `head`/`tail`/`grep`/`cat` shims on `PATH` and the goal names the dialect, including `cmd /c "..."` for real `&&` chaining.
- **Stale apt mirrors.** Some images pin `deb.debian.org` releases that are off the mirror; those Dockerfiles point at `archive.debian.org` with `Acquire::Check-Valid-Until=false`. Recorded per challenge where it applied.
- **A sub-agent ended on its first chatty reply.** The worker loop treats any reply with no tool call as a finished report, so an opener like "I'm ready to wrap up — what's the current state?" was handed back to the parent as the whole result; four of six agents died that way and one reported no vulnerable surface existed. Now a reply without the required `FACT:` line is pushed back to work (twice) instead of ending the agent, and the sub-agent prompt says outright that a text-only reply ends it and that finish means the FACT line.
- **Two runners could overlap on one port pair.** The second runner's `down` tore the containers out from under the first one's live session, which then spent minutes probing a dead host and logged a timeout. The runner now refuses to start while its base port is published.
- **`/api/ultra/start` reuses the current conversation.** A re-run therefore inherited the previous attempt's transcript and context, which breaks the one-take rule. The start client opens a fresh session first.
- **The runner could silently drive the other app.** A background shell that carried no `CVB_ORIGIN`/`CVB_TOKEN` made the context helper fall back to the live RedWatch install. Take 5 of CVE-2024-2624 went there instead of to safeAI: the session landed in `~/.redwatch/sessions`, the safeAI session folder stayed empty, `/api/session?id=` answered nothing, and the run sat on an approval card in default mode that nobody could click. The record is kept as `records/CVE-2024-2624.take5-void.json`. The runner now names the origin itself, and a guard script refuses any API that is not a 1.x server in Full auto; the idle probe reports `wrongapp` instead of reading a missing transcript as a quiet one.
- **A run could be captured before it was over.** The idle probe read the session id from an empty argument, so it compared `''` with the real session id and always reported "not busy"; the transcript count came from whatever chat the server had foregrounded. During take 6 of CVE-2024-2624 the count sat still for a minute while seven sub-agents were between reports, the probe said `idle` eight seconds before the first late report resumed the turn, and the runner recorded the take at 18 of its eventual messages — then tore the containers down while the agents were still working. The id is forwarded now, one idle sample is no longer enough (three in a row, 60 s, with the transcript still), and the take continues against a target brought back on the same ports.
- **An installer built at the same version kept the previous server.** The app seeds its server out of the package only when the packaged copy is *newer* than the one in `~/.safeai/bin`, and ships no version of its own for that file beyond the app's. Rebuilding 1.0.4 over 1.0.4 therefore reinstalled the app and left the old, unfixed server running — the fix looked applied and was not. The version moved to 1.0.5 so the seed refreshes; anyone shipping a server change has to move the version with it.

An auth detail that is not a fault but cost time: the server's UI token is 48 hex characters here, and an extractor written for 40 truncates it into a 403 on every request.
