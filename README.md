# safeAI

A small desktop agent for defensive security work on your own code and your own machine.

**It is safe to run.** There is no account, no dashboard, no telemetry and no auto-update. You point it at one API endpoint you chose and it talks to that endpoint directly. Nothing else is sent anywhere. The whole app is in this folder (a local server and an Electron window), so you can read every line of what it does.

Every finding is expected to carry three things: the sink as `file:line`, why the untrusted value reaches it, and the observable proof. If one of those is missing, the app should say so instead of calling it a finding.

## What it is for

- Secure code review: read the code, follow the untrusted value to the sink, and show the fix.
- Incident triage: build a timeline from logs, say what ran, then contain, remove and recover.
- Detection engineering: Sigma, YARA, Suricata/Snort and SIEM queries written against what is actually there.
- Hardening: OS, cloud, container, CI, identity, TLS, permissions, dependencies and secrets.
- Threat modelling and security architecture, with the reasoning written down.

## What you need

1. An endpoint that speaks the Anthropic Messages API (`POST /v1/messages`).
2. An API key for that endpoint.

Neither one is baked in. Both are typed in once on first launch and saved only on this computer.

## Run it

You need Node.js 18 or newer. If you do not have it, install it from <https://nodejs.org> first.

- **Windows:** double-click `start.cmd`.
- **macOS and Linux:** run `./start.sh` in this folder (or `sh start.sh`).

Either way the first run installs the app's dependencies and then opens the window; later runs open straight away. If you would rather do it by hand:

```
npm install
npm start
```

On first launch paste the endpoint (for example `https://api.example.com/v1`) and your key, and press Continue. Both fields are checked before they are saved.

## What is in it

- One chat per task, with an editable board that keeps the important facts when the transcript gets long.
- File reads, edits, writes, search, glob, a shell, and an owned PowerShell session on Windows.
- A Docker switch: when Docker is installed and running, commands can run in a throwaway Linux container instead of on the host.
- An unattended audit mode that walks a target through a fixed set of phases and writes a report.
- A mission view: sub-agents fan out on a radial graph, each with its own model and status.
- Full auto mode: run edits, commands and deletes without approval prompts. Approvals are back in the other modes.

## Where your data goes

Conversations, settings, the endpoint and the key live in `~/.safeai` on this computer. The only network traffic is to the endpoint you chose.

## Platform notes

The window and the shell work the same on Windows, macOS and Linux. Some pieces are Windows-only because the thing they drive is Windows-only: the owned PowerShell session, the `.lnk`/`.bat`/`.ps1` launcher routing, and the click-free PowerShell step in a hunt. Elsewhere commands use `$SHELL`, and a tool that cannot run is not offered to the model, so it falls back to the shell instead of failing.

The Docker sandbox works on all three. On Linux the Docker daemon has to be installed and running, and on Linux and macOS the app can start it but cannot install it for you.

This copy is source, and the latest version of it lives at <https://github.com/DanielSYN/SAFEAI>. Installed builds do not self-update, so to update, replace this folder with a newer copy.

## Build an installer

```
npm run dist          # Windows, NSIS
npm run dist:mac      # dmg + zip, has to be built on a Mac
npm run dist:linux    # AppImage + deb, on Linux or on Windows through Docker
```

The output is written to `dist/`. A macOS build is unsigned, so Gatekeeper warns on first open: right-click the app and choose **Open**, or run `xattr -dr com.apple.quarantine /Applications/safeAI.app`.

## Licence

MIT.
