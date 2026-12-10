# Architecture

This guide describes the source at `main` `361a92b` plus the 1.0.5 bump. It is about how the
program is put together, not about installing it; the README covers running and packaging,
and `package.json` owns the release targets. Where a statement depends on the build rather
than the source it says so.

safeAI is two processes and one state directory. There is no server component, no account
and no control plane: the only outbound traffic that matters is to the API endpoint the user
typed in.

## Runtime topology

| Component | Where it runs | Responsibility |
|---|---|---|
| `main.js` (Electron main) | user's desktop | Window, tray, menu, remembered bounds, spawns and restarts the server, routes shell switches and a headless CLI |
| `server/safeai.mjs` (Node) | child of `main.js`, or a plain `node` process | HTTP API, static client, agent loop, tools, sandbox and CLI control |
| Browser window | `127.0.0.1:<random port>` | The whole UI; no remote assets |
| Docker sandbox | optional, per ultra run | Throwaway `node:24-bookworm` with the project at `/work`, for `run_command{box:true}` |
| User endpoint | whatever `baseUrl` says | `POST /v1/messages` only |

`main.js` starts the server with `ELECTRON_RUN_AS_NODE=1` and `SAI_HOST_STDOUT=1` (`main.js:338-342`), reads the
`__SAI_WINDOW__ <url>` line off its stdout and opens that URL (`main.js:360`). The same
file can be used headless: `safeai -p "<task>"`, `safeai report <id>`, `safeai verify`
(`server/safeai.mjs`, parsed from `8439` and dispatched at `8472-8533`). A desktop launch keeps the server alive when the window is
closed, hides to tray, and restarts a crashed server with a growing delay up to three times
(`main.js:369-391`). `--port` pins the port; `--no-open` prints the link instead of opening a
window.

The client is one `String.raw` literal inside `server/safeai.mjs`. It is served from memory
and has no build step.

## Trust boundaries

The listener is loopback-only, so there is no network perimeter; the boundaries that matter
are between a web page, the server and the shell.

- **Bind and host check.** `server.listen(port, '127.0.0.1')` (`server/safeai.mjs:7546`), and
  every request must carry `Host: 127.0.0.1:<port>` or `localhost:<port>` or it gets 421
  (`7558-7561`). That block is what stops DNS rebinding.
- **Two-part auth.** `GET /?t=<token>` trades the launch token for an HttpOnly,
  `SameSite=Strict`, `Secure` page cookie named `sai_<port>` (`7550-7556`, `7563-7566`).
  Every `/api/*` call then needs `x-safeai-token` and, when the browser sends one, an `Origin`
  equal to the loopback origin (`7607-7609`). POST bodies must be JSON (`7611-7612`).
- **Page hardening.** A per-request CSP nonce, `script-src 'nonce-…'`, `default-src 'none'`,
  `frame-ancestors 'none'` plus COOP/CORP headers (`7577`, `6898-6905`).
- **Cookie shadowing.** Cookies are host-scoped, not port-scoped, so another app on loopback
  could plant a value; the cookie reader keeps every duplicate and accepts a match in any of
  them (`6926-6933`, `7556`).
- **Child environment.** Shell children do not inherit the ambient environment wholesale:
  `childEnv()` drops secret-looking names and passes `SAFEAI_*` through (`1266-1273`).
- **Sandbox is a convenience, not an isolation claim.** The container runs with the project
  bind-mounted at `/work` and default networking, and the model reaches it by `docker exec`
  from the host (`2180-2191`, `5922-5929`). Anything the host can reach, the box can usually
  reach too.

## Agent execution and storage

`HOME` is `~/.safeai`, or `SAFEAI_HOME` (`71`). `hardenHome()` applies private ACLs/modes at
startup (`215`), and `writePrivate()` is the writer for files that may hold a key.

| Path | Holds |
|---|---|
| `config.json` | endpoint, key, model, reasoning, mode, folder, UI settings |
| `sessions/index.json`, `sessions/<id>.json` | session list and full transcripts |
| `hunt/<id>.md` | the board: the fact sheet that survives transcript trimming |
| `spill/` | tool output too large to keep inline |
| `guides.json` | library entries the app stores and searches |
| `SAFEAI.md` | per-folder project memory |
| `app-window.json`, `app-host.log`, `app-profile` | window bounds, host log, Electron profile |

A session carries its own `cwd`, model pin, todos, ultra config and abort handle (`3752-3800`).
The loop is step-bounded by `MAX_STEPS` and continues a truncated reply up to
`MAX_CONTINUE`. Tool output is bounded (`MAX_TOOL_OUTPUT`) and anything larger goes to
`spill` with a head/tail marker (`341-367`), so one noisy command cannot eat the context.

Board writes are merged, not replaced: the ledger fields (`proven`, `rejected`, `files`,
`context`) are unioned with the previous board, state fields are updated in place, duplicates
are dropped and four fields carry a trim budget (`BOARD_MERGE`, `BOARD_TRIM`, `498-620`). The
board, not the transcript, is what the prompt re-injects once the transcript is compacted.

Sub-agents are `task` calls. The default fan-out is ten at once, a worker may start its own
workers to depth two, and nested workers have their own cap (`153-160`). A worker gets a fresh
context, the same tools minus `update_todos` (and minus `task` once at the depth cap), and no
view of the parent conversation (`4966-4976`, `2794-2799`). Each worker is a session node the
mission graph shows; reports land as messages the moment they finish.

## Model routing

One endpoint, one wire shape. `baseUrl` is the full base including its version segment, and
the client only ever calls `POST /v1/messages` (`3482`). Models come from the endpoint's own
list (`GET /api/models`), with short aliases that are only spellings (`51-60`). A helper or
fallback route can be pinned for cheap writes and for a quota error, and it is recognised
separately so it never inherits the hunter's settings (`64-68`, `6204-6206`).

Thinking effort is a named level mapped to a budget, and `max_tokens` is raised to fit the
budget rather than being sent below it (`3223-3233`). Usage folds Anthropic's cache counters
into the prompt count so the meter is honest (`3126-3132`). Stream events are parsed into
text, thinking and tool calls; prompt sizes and cache hits are printed under `SAI_TRACE`
(`3501`, `3588`).

## Tools and permissions

The tool table is `TOOLS` (`1810-2793`): `list_dir`, `read_file`, `search`, `glob`, `unpack`,
`write_file`, `edit_file`, `run_command`, `cli`, `cdp`, `web_fetch`, `websearch`, `guide`,
`board`, `task`, `update_todos`. Specs are filtered per caller, so `cli` is absent off Windows
and `task` is absent when sub-agents are off (`2794-2799`).

- `search` runs through a worker with a time budget, so a bad regex cannot hang the loop
  (`1748-1808`).
- `run_command` picks host shell, the owned CLI, or `docker exec` when `box` is set; launchy
  commands and sandbox commands run long, everything else is capped (`2180-2218`).
- `cli` drives an owned PowerShell session rooted in a private folder, with a sentinel prompt
  and stuck-timeout recovery (`1479-1672`).
- `cdp` launches or attaches an Electron/Chromium app with a debugging port and evaluates over
  DevTools, reusing the profile so cookies and clearances survive (`1673-1744`).

Permission modes are `default`, `auto`, `plan` and `bypass` (`7379`, `2899-2960`). Edits are
free in `auto`; outside-folder edits, risky commands and host-changing actions raise a
pending approval, which `POST /api/approve` answers. `bypass` answers every prompt itself.

Scope is parsed from the ultra form's scope and the board's `scope:` line and enforced for reads and
for `web_fetch` (`734-813`, `scope.mjs`). The network half lives in the separate guard module: it
reads the same scope text, applies `deny-host` globs and `cidr:` ranges, and stays dormant when the
scope names no host, so a prose-only task keeps the old behaviour. The guard is not wired on shell
commands and does not gate writes: `checkArgs` exists but safeAI calls only `checkUrl`.

## Knowledge

`guide` stores and retrieves short factual notes: the fact, the command shape, the guard, the
`file:line`. The library is capped at 500 entries, writes are taken under a file lock so
parallel agents cannot overwrite each other, and duplicates update in place (`2662-2707`).

`websearch` has two modes: general web through 4get instances, and `exploit` through Sploitus,
rendered as separate result sections (`1086-1143`, `2595-2640`). `web_fetch` returns text, never
runs anything. Internet access is best-effort; a block or a non-200 is reported as a note
rather than an exception.

Guides left by the app are hints, not ground truth: the source file and the measured result
win.

## Unattended runs

`POST /api/ultra/start` takes target, goal, scope, `sandbox`, agent count, `mode`, `clicks`,
`loader` and `mutations`, and seeds the board from the form (`7427+`). There is no step budget:
phase notes fall on their own absolute steps (exec 0/5/12/22/30/40, audit 0/8/20/36/50, both
0/5/14/24/32/40), and a leg re-anchors that clock. An ultra turn rides the hunt frame with a higher
time budget and a board that caps how much it carries (`4103-4111`, `5647-5657`). `app.mode` starts
at `bypass` (`3948`), which is what makes the run unattended.

The same session is resumed when a new start names a live target inside six hours; a different
target waits for the busy slot.

## Reporting

A finished session becomes markdown, JSON and SARIF from one parsed row set, so the three
cannot disagree. Verdict and chain come from the board, evidence is the ordered successful
tool calls, and the reply is kept whole because that is where the chain and the fix are
(`8212-8436`). Every proven/delivered line is re-opened: a cite that no longer matches moves the
line to Unverified with the reason, and a failing cite comes out as `review` in JSON and SARIF.
A CVSS vector, when present, decides the band; severity is otherwise a wording guess.

## Optional capabilities

- **Docker sandbox.** `dockerOk()` requires a live daemon, so installed-but-closed and absent
  look different and the form can say "open" instead of "install" (`5848-5856`). Windows can
  install through `winget`; Linux and macOS can start the daemon but not install it.
- **Headless transport.** `SAI_HOST_STDOUT` swaps the browser launch for the
  `__SAI_WINDOW__ <url>` marker on stdout (`86`, `6989-6990`); without a host the
  launcher prints the link and asks for Ctrl+C.
- **Self-update.** `version.json` plus a hash, checked at most once a day, `SAFEAI_NO_UPDATE_CHECK=1`
  to disable. The shell passes its own exe through `SAI_APP_EXE`, so an update replaces the
  whole app instead of swapping the server under an old window (`7761-7997`). In this source
  copy `BRAND.site` is empty, so the update row is hidden and updates are off until a site is
  set.

## Controls and diagnostics

`SAFEAI_API_KEY`, `SAFEAI_API_BASE` and `SAFEAI_MODEL` override the saved config. Caps:
`SAFEAI_MAX_AGENTS` (10), `SAFEAI_AGENT_DEPTH` (2), `SAFEAI_MAX_NESTED_AGENTS` (5),
`SAFEAI_MAX_STEPS` (1000), `SAFEAI_MAX_CONTINUE` (20), `SAFEAI_CONTEXT_TOKENS` (128000),
`SAFEAI_TURN_MAX_MS`, `SAFEAI_ULTRA_TURN_MAX_MS` (90 min). `SAFEAI_SUBAGENTS=0` removes
fan-out; `SAFEAI_SCOPE=0` removes the guard; `SAFEAI_SYSTEM_PROMPT=full` sends the
full built prompt instead of the minimal one.

`safeai verify` hashes the installed copy against the published one. `SAI_TRACE` prints
prompt, cache and SSE lines. `app-host.log` is the shell's own log of server stdout/stderr with
the access token redacted; the tray writes the last 400 lines to a preview file and opens it
(`main.js:68-77`, `307-312`).

## What this guide does not claim

- It does not claim container isolation beyond the mount and default networking above.
- It does not claim the endpoint, model names or the update site: all are settings, and this
  copy ships with the site empty.
- It does not claim a score. Coverage and severity are only as good as the run that
  produced them.
