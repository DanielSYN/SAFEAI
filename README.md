# safeAI: AI security audit agent for your own apps, code and APIs

**safeAI is an open-source AI security agent that audits your own web apps, APIs and code from an external attacker's point of view — it finds vulnerabilities, proves them with evidence, and exports a prioritized fix report in Markdown, JSON and SARIF.**

A desktop agent for looking at your own code, your own machine or a page you are allowed to look at — and telling you what is wrong with it, with the proof attached.

### Why safeAI

| | safeAI |
|---|---|
| **vs. static scanners (SAST)** | Follows untrusted input to the sink and proves reachability, instead of flagging patterns. |
| **vs. a general AI chat** | Runs a hunt with a proof ledger and parallel sub-agents; only findings with a `file:line`, a source and an observable result reach the report. |
| **vs. a manual pentest** | Unattended Ultra runs, scoped to the hosts and paths you name, with a clean replay before write-up. |
| **Output** | Markdown, JSON and SARIF from one parsed row set, CVSS-banded severity, ready for GitHub code scanning or your tracker. |
| **Privacy** | Local, loopback-only, no account, no telemetry. Bring your own Anthropic-compatible endpoint. |

**Use it for:** secure code review · web app and API security testing · vulnerability discovery and proof · incident response triage · detection engineering (Sigma, YARA, Suricata) · hardening and threat modelling.

It is **defensive** by design. There is no scanner list to maintain, no account, no dashboard and no telemetry. You hand it one API endpoint you chose yourself; it talks to that endpoint and nowhere else unless a tool asks for the web. Everything else runs locally, from a folder you picked, with your own rights.

The point is the evidence, not a score. Every finding is supposed to carry three things: the sink as `file:line`, the untrusted value that reaches it, and something observable that settles it — a marker file, a printed token, a request, a crashing input. If one of those is missing, the app says "not proven" and names what would settle it, instead of quietly calling it a finding.

## The short version

- **It runs a hunt, not a chat.** The agent keeps a proof ledger: what is proven, what was ruled out and why, what is still a guess. Only proven lines survive into the report.
- **It fans out.** Sub-agents get fresh contexts, work in parallel, and can start their own workers two levels deep. Ten ahead at once is the default.
- **You can watch it think.** The mission view draws the whole orchestration live: who was spawned, what each one is on, and the one fact each came back with — greyed the moment its `file:line` stops resolving.
- **It checks its own homework.** Before writing up, it is told to delete anything it planted and replay from a clean start. Afterwards every `proven` line is re-opened and re-read; a cite that changed drops out of the report into **Unverified**.
- **It is one machine and one window.** Loopback only, token-authenticated, no daemon, no scheduled scan, no phone-home.

## What's inside

The UI is small and every part of it earns its place:

| Surface | What it does |
|---|---|
| **Ask / Auto / Plan / Full auto** | One switch for the whole app. Plan is read-only; Full auto asks nothing. Full auto is the launch default. |
| **Ultra** | The unattended form: target, goal, scope, agents, Docker. It walks the phases on its own and pushes a clean replay before it writes up. |
| **Mission** | Live graph of the chat's agents. Radial layout, drag and maximise, click a node for its description. Phases, step and agent counts, and per-agent evidence state. |
| **Board** | The chat's own markdown fact sheet, split by field, surviving compaction and restarts. The transcripts are not what survive a long run — the board is. |
| **Split view** | Two chats side by side (`Ctrl+Shift+S`) when one grep is not enough. |
| **Search** | Every conversation, instantly (`Ctrl+K`). |
| **Tray** | Closing hides the window, the server stays up. Quit from the tray, or use the tray to open the log. |
| **Report** | Markdown, JSON and SARIF exported from one parsed row set, with severity from a CVSS vector when one exists. |

## Three rules it tries to keep

- **Only what you named.** A scope on the ultra form or on the board becomes a real limit on the read tools and `web_fetch`, not just a polite instruction. No scope, no limit — a plain chat behaves like a plain chat.
- **A refusal stands.** If the model says the surface is clean, or that a chain cannot be completed, the turn ends there. No re-asking the same question hoping for a different answer, and no amnesia on the next turn.
- **Nothing is "proven" because it was read.** Shell output, versions and line numbers are quoted from what actually ran. Reading a handler tells you where a sink is; it does not prove an attacker reaches it.

That also makes it boring in a good way. It is a tool for looking at things you already have permission to look at, not a scanner that wanders off on its own. Everything runs as you, in a window on loopback, from a folder you picked. When the model writes a bad command in Full auto, it is the same bad command you could have typed yourself.

The usual reading: keep it on a test machine or a folder you can restore, leave it in Ask or Auto until you trust the run, and read the approval card before you press Allow.

## What it is for

- Secure code review: read the code, follow the input to the sink, show the fix.
- Incident triage: build a timeline from logs, say what ran, then contain, remove and recover.
- Detection engineering: Sigma, YARA, Suricata/Snort and SIEM queries written against what is actually there.
- Hardening: OS, cloud, container, CI, identity, TLS, permissions, dependencies and secrets.
- Threat modelling and security architecture, with the reasoning written down.
- A second pair of eyes on a web app or an API you are testing: replay a request, prove reachability, write the report.

## What you need

1. An endpoint that speaks the Anthropic Messages API (`POST /v1/messages`).
2. An API key for that endpoint.

Neither is baked in. The base URL is the full base including its version segment (for example `https://api.example.com/v1`). Both are typed in once on first launch, checked, and saved only on this computer.

## Run it

You need Node.js 18 or newer. If you do not have it, install it from <https://nodejs.org> first.

- **Windows:** double-click `start.cmd`.
- **macOS and Linux:** run `./start.sh` in this folder (or `sh start.sh`).

Either way the first run installs the app's dependencies and then opens the window; later runs open straight away. By hand:

```
npm install
npm start
```

On first launch paste the endpoint and your key, then press Continue. The key is verified against the endpoint's model list before it is saved, and the model list that comes back is what the model picker offers.

Settings has a **folder** field: the app reads and writes relative to it, and approval cards outside it are marked. Pick the project you are working on, not your whole home directory.

This copy is source. Ready-built downloads are on the Releases page: <https://github.com/DanielSYN/SAFEAI/releases> — the Windows installer is `safeAI-Setup-<version>.exe` (unsigned, so SmartScreen warns once), and the zip beside it is the same source. There is no self-update; to move to a newer one, install the newer build over this or replace this folder.

To build it yourself there is a Windows installer target (`npm run dist`) and the same `npm run dist:mac` / `npm run dist:linux`; see **Build an installer**.

## Approval modes

The switch sits in the top bar and applies to the whole app.

| Mode | What it does |
|---|---|
| **Ask** | Asks before every edit and every command. |
| **Auto** | Edits inside the folder and ordinary commands run. Risky commands ask — recursive deletes, disk and partition work, shutdown, admin rights, registry and system settings, permission changes, `curl \| sh`, history rewrites, publishes, deploys, system-wide installs, killing processes, scheduled tasks, reading keys and cookie stores, writes into system paths. |
| **Plan** | Read-only. The model researches and proposes; writes and commands come back as "skipped in plan mode". |
| **Full auto** | Nothing is asked. Edits, commands, deletes and anything outside the folder all run on their own. Use it in a folder you can restore. |

Full auto is the launch default, because a hunt should not stall on a card. `-a`/`--auto` and `-y`/`--yes` override it per launch, and the switch turns it back off.

An approval card can mint a standing rule for that chat — **Always allow "<prefix>"** for a command shape, **Always allow <host>** for a fetch — and one "outside the folder" approval covers outside reads and edits for the rest of the chat. Reply **Deny** and the call fails with the reason, which the model then reads.

## Ultra runs

`/ultra` (or the chip) opens a form: target, goal, scope, agents, and a Docker switch.

- The run is unattended: it walks the phases itself - recon, surface map, prove, close - and nobody has to answer anything. Full auto, the launch default, is what lets it run without a click.
- There is no step budget to set. The phases fall on their own step numbers and the run goes until the chain is proven; the only ceiling is 1000 steps in one turn. If it tries to settle with nothing executed, it is sent back down a leg, up to 12 times a turn, so a closed target is still written up honestly. A leg reopens proving and re-anchors the phase clock; there is no leg cap. Agents are the parallel fan-out (1-24, default 10).
- Before it writes up, it is told to delete anything it placed by hand and replay from the start, so the report describes a clean chain rather than a lucky one.
- A new start against a live target inside six hours resumes that run instead of starting a second one.
- The ultra chip stays in the header for as long as the run exists and shows its phase; the mission view is where you watch it.

## The mission view

Every chat that spawns agents grows a graph. The root is the chat; each node is an agent or a tool call, placed outward, never on a tidy grid. Click a node for what it was told to do and what it found. Dark, thin links, small dots — the shape of the run, not a dashboard.

Two lines per agent matter and only those: its `INTENT:` when it opens, and its final `FACT:` when it closes. A fact is green only while its cite still resolves; lose the cite and the node visibly drops to a lead. The panel carries the phase, the step count, and tiles for proven, rejected, live facts and agents.

The graph is in memory only and dies with the process, and finished nodes are pruned past eighty so a long run stays legible. The transcript and the board are the record; the graph is the orchestration around them.

## The board

Once a conversation gets long enough to trim, the app starts a markdown fact sheet for it (`~/.safeai/hunt/<id>.md`). The board, not the transcript, is what survives compaction and gets re-injected into the next prompt.

It is laid out like a handover: objective, requirements, decisions, work state, next move, relevant files and important context, with sections that survive a restart because the writer owns the headers. Writes are merged per field: the ledgers (`proven`, `rejected`, `files`, `context`) are unioned with what was already there, so a rewrite cannot quietly drop a fact the run paid for, duplicates are dropped, and four fields have a length budget so one runaway list cannot push the tail out of the file.

The model writes it with the `board` tool. A **Board** chip appears in the header once there is one and shows it. It is the model's own notes, so treat it as a claim sheet — and the report re-tests every `proven` line's cite before printing it.

## Scope, and what the guard actually does

The scope is free text on the unattended form and on the chat's board. The prompt asks the model to honour it; a small guard in `server/scope.mjs` refuses the call when it does not. That is defence in depth for people, not a sandbox for the machine.

What is parsed out of the scope text:

- Paths — a drive path, a UNC share or a `%VAR%` path — become the only roots **read** tools may read (`list_dir`, `read_file`, `search`, `glob`, `unpack`).
- Hosts appear only when the scope actually shows a URL. Those hosts, plus these directives on their own lines, drive `web_fetch`:

```
host: app.example.com           # an explicit allow (a URL in the text does the same)
deny-host *.ads.example.com     # always wins, even over an allow
cidr: 192.0.2.0/24              # a range; a bare IP or CIDR bullet works on its own
port: 443                       # pin ports; no port: line means any
deny-path /admin/*              # a glob on the URL path
```

Matching is exact, `*.suffix`, or the parent zone of a listed host (`app.example.com` opens `*.example.com`, not the apex); `no-subdomains` turns the parent zone off. Loopback, `host.docker.internal` and the payload ports `55470`/`8848` always pass, so your own probes are never blocked by your own scope. A `host:port` smuggled into a URL is checked too.

A refusal is not a warning: the call fails before the approval card, and the reason goes back to the model as the tool result, so it routes around the block instead of repeating it.

Two honest limits: the guard is wired only on `web_fetch` and the read tools. A shell command is not host-checked, so `curl https://elsewhere/x` typed into a scoped run still runs, and there is no write/mutation gate — deciding whether a `POST` is safe is the model's job. `SAFEAI_SCOPE=0` disables enforcement entirely.

## Reporting

A finished conversation becomes markdown, plus JSON and SARIF from the same parsed rows, so the three cannot disagree. Verdict and chain come from the board, evidence is the ordered successful tool calls, the fix comes from an explicit fix line or the closing reply, and the closing reply is kept whole because that is where the reasoning lives.

Every `proven` and `delivered` line is opened again: its `file:line` is re-read, and a line whose file or line no longer says the same thing is moved into **Unverified** with the reason instead of being printed as settled. In the JSON and SARIF, a failing cite comes out as `review` and a row with no cite at all is not pinned to a location.

Severity is a wording guess, not a score: a CVSS base vector, when present, decides the band, and otherwise execution beats a write beats an observation. Export the JSON or SARIF from the report dialog or `POST /api/report` if a tracker wants to ingest it. Reports are written to `~/.safeai/reports/`.

## Tools

`list_dir`, `read_file`, `search`, `glob`, `unpack` (`.asar`, `.zip`, `.jar`, `.nupkg`, `.vsix`, `.crx`, `.whl`, Office archives), `write_file`, `edit_file`, `run_command`, `cli`, `cdp`, `web_fetch`, `websearch`, `guide`, `board`, `task`, `update_todos`.

- `cli` is an owned PowerShell session on Windows and is not offered elsewhere.
- `cdp` launches or attaches an Electron/Chromium app with a debugging port, so a UI can be driven and its renderer evaluated.
- `websearch` is general web through 4get, and `exploit` mode through Sploitus, with Bing as the last resort.
- `guide` is a small local library of hard-won facts — command shape, guard, `file:line` — written under a lock so parallel agents cannot overwrite each other; `task` is a sub-agent.
- Specs are filtered per caller, so a tool that cannot run is not shown to the model; it falls back to the shell instead of failing.

## Sub-agents

A worker gets a fresh context, the same tools minus `update_todos` (and minus `task` at the depth cap), and no view of the parent conversation. A worker may start its own workers to depth two, with its own cap of five. Each worker is a node on the mission graph and reports back the moment it finishes — the parent is not blocked waiting for a whole batch.

Fan-out defaults to ten at once; `SAFEAI_MAX_AGENTS`, `SAFEAI_AGENT_DEPTH` and `SAFEAI_MAX_NESTED_AGENTS` move those numbers, and `SAFEAI_SUBAGENTS=0` takes the whole thing away.

## The Docker switch

When Docker is installed and its daemon answers, the form offers a sandbox: a throwaway `node:24-bookworm` container with the project mounted at `/work`, and the model reaches it by `docker exec`. It is for compilers, fuzzers and tools you would rather not install; the Windows target still runs on the host.

The switch only turns on after the daemon answers, so installed-but-closed and absent look different and the form says "open" instead of "install". Windows can install Docker through `winget`; Linux and macOS can start the daemon but not install it for you.

It is a convenience, not an isolation claim. The project is bind-mounted and networking is default, so anything the host can reach, the box can usually reach too.

## Headless CLI

```
safeai "<task>"          open the app and start a task
safeai -p "<task>"       one task, headless, result printed
safeai -c                open the app and continue the last chat here
safeai login / logout    save or remove the key without a desktop
safeai usage             show the credit balance
safeai report <id>       write the report for a saved chat
safeai verify            hash this copy and compare it to the published one
```

`-p` runs one task headless and prints the result; with no terminal to answer, it approves writes and commands itself. `--no-open` prints the app link instead of opening a window; `--port` pins the port. `-h` prints everything above.

## Where your data goes

Conversations, the board, spill files, reports, the endpoint and the key live in `~/.safeai` (or `SAFEAI_HOME`). On Windows the folder gets a private ACL at startup and files that may hold the key go through a private writer.

The page itself is loopback-only and needs a per-process token, so another local app cannot drive it by accident. The only traffic is the endpoint you chose, plus the search engines if the model uses `websearch`, plus whatever a tool you asked for fetches. There is no telemetry, no account and no control plane. In this source copy the update site is empty, so nothing is checked for updates; set `SAFEAI_UPDATE_BASE` to a site serving `version.json` to turn `update` and `verify` on.

## Settings and environment

`SAFEAI_API_KEY`, `SAFEAI_API_BASE` and `SAFEAI_MODEL` override the saved config. `SAFEAI_TEMPERATURE` (0–2, default 1.0) and `SAFEAI_REASONING` (`auto`, `low`, `medium`, `high`, `max`, `off`) set sampling and thinking effort. `SAFEAI_SYSTEM_PROMPT=full` sends the full built prompt instead of the minimal one.

Caps and switches: `SAFEAI_MAX_AGENTS` (10), `SAFEAI_AGENT_DEPTH` (2), `SAFEAI_MAX_NESTED_AGENTS` (5), `SAFEAI_AGENT_TIMEOUT_MS` (30 min), `SAFEAI_MAX_STEPS` (1000), `SAFEAI_MAX_CONTINUE` (20), `SAFEAI_CONTEXT_TOKENS` (128000), `SAFEAI_TURN_MAX_MS`, `SAFEAI_ULTRA_TURN_MAX_MS` (90 min). `SAFEAI_SUBAGENTS=0` removes fan-out; `SAFEAI_SCOPE=0` removes the guard. `SAI_TRACE` prints prompt, cache and stream lines.

## What it does not do

- It is not a sandbox. Everything runs with your rights, so Full auto can delete what you could delete.
- It does not scan on its own. A scope with no path and no host enforces nothing; you still point it at things.
- It does not check hosts on shell commands, and it does not gate writes.
- It does not run a second pass to overrule a refusal, and it does not carry a chat's conclusion into an unrelated one.
- It does not claim container isolation beyond the mount and default networking above.
- It does not score. Coverage and severity are only as good as the run that produced them, and a green report is not a clean bill of health.

## Platform notes

The window and shell work the same on Windows, macOS and Linux. A few pieces are Windows-only because the thing they drive is: the owned PowerShell session, `.lnk`/`.bat`/`.ps1` launcher routing, and the click-free PowerShell step in a hunt. Elsewhere commands use `$SHELL`.

## Build an installer

```
npm run dist          # Windows, NSIS
npm run dist:mac      # dmg + zip, built on a Mac
npm run dist:linux    # AppImage + deb, on Linux or via Docker
```

Output goes to `dist/`. Both builds are unsigned, so the first launch warns: on Windows press **More info → Run anyway**, on macOS right-click the app and choose **Open**, or run `xattr -dr com.apple.quarantine /Applications/safeAI.app`.

## Code signing

The Windows installer is not signed yet, so SmartScreen shows "Windows protected your PC" on a fresh download: press **More info → Run anyway**. A signature would replace "Unknown publisher" with a verified name; it would not remove that warning on its own, because SmartScreen trust builds from download history.

The plan is to sign through the [SignPath Foundation](https://signpath.org), which gives open-source projects a free code-signing certificate. Applications are open and this project is a candidate (MIT, no dual licensing, public repository, existing releases). Until that is approved, releases are unsigned and each one says so.

Code signing policy, as the foundation requires it to be published:

- Signed artifacts are the release installers and archives on the Releases page.
- Signing runs in CI from the committed source; no artifact is signed by hand.
- Every release needs the approval of a maintainer before it is signed.
- If SignPath approves the application, the attribution will read: *Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).*

## Licence

MIT. The scope guard is adapted from pentestkit's `guardrails.py` (MIT, © 2026 lordx64). See `NOTICE`.
