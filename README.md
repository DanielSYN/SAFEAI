# safeAI

A small desktop agent for defensive security work on your own code and machine.

It is safe to run. There is no account, no dashboard, no telemetry and no auto-update: you point it at an API endpoint you chose and it talks to that endpoint directly. Nothing is sent anywhere else.

It runs on Windows, macOS and Linux. A local Node.js starts the server and Electron draws the window; both come from this repo, and `npm start` works the same way on each platform.

## What it is for

- Secure code review: read the code, follow the untrusted value to the sink, and show the fix.
- Incident triage: build a timeline from logs, say what ran, then contain, remove and recover.
- Detection engineering: Sigma, YARA, Suricata/Snort and SIEM queries written against what is actually there.
- Hardening: OS, cloud, container, CI, identity, TLS, permissions, dependencies and secrets.
- Threat modelling and security architecture, with the reasoning written down.

Every finding is expected to carry three things: the sink as `file:line`, why the value reaches it, and the observable proof. If one of those is missing, the app should say so instead of calling it a finding.

## What you need

1. An endpoint that speaks the Anthropic Messages API (`POST /v1/messages`).
2. An API key for that endpoint.

The app ships with neither. Both are collected on first launch and saved only on your computer. Nothing is baked into the build, so any compatible endpoint works.

## Run it

```
npm install
npm start
```

On first launch, paste the endpoint (for example `https://api.example.com/v1`) and your key.

Node.js 18 or newer is needed for the local server, and the repo needs `electron` to build the window.

## What is in it

- One chat per task, with an editable board that keeps the important facts when the transcript gets long.
- File reads, edits, writes, search, glob, a shell and an owned PowerShell session on Windows.
- A Docker switch: when Docker is installed and running, commands can run in a throwaway Linux container instead of on the host.
- An unattended audit mode that walks a target through a fixed set of phases and writes a report.
- A mission view: sub-agents fan out on a radial graph, each with its own model and status.
- Full auto mode: run edits, commands and deletes without approval prompts. Approvals are back in the other modes.

## Where your data goes

Conversations, settings, the endpoint and the key live in `~/.safeai` on this computer. The only network traffic is to the endpoint you chose.

## Build an installer

```
npm run dist
```

The NSIS installer is written to `dist/`.

## Licence

MIT.
