# Bugs hit in safeAI

Same numbering style as RedWatch's `BUGS.md`, but prefixed `S` so a number here
is never confused with a RedWatch id. Where a bug is shared with RedWatch the
RedWatch id is named in brackets. Every entry is something that went wrong on
this machine and its evidence trail; nothing is a guess.

Legend: **FIXED** = change is in the tree and proven �� **OPEN** = still broken ��
**WORKAROUND** = behaviour known, we step around it.

Status is as of build 1.0.9.

## Context and memory

S1. **A nudge pushed the real ask out of the request.** FIXED in 1.0.7.
   `apiMessages` rebuilt every message and dropped the `quiet` flag on user
   turns. `workSet` then read a nudge ("continue", an ultra phase note, a late
   sub-agent report) as if the user had just typed it: the live turn was
   measured from the nudge and the ask fell off the front of the window. The
   flag now survives to the wire, and so does the other copy that was still
   dropping it, a quiet message that lands between a tool call and its results.
   The last one was found by the new `sai-window.test.mjs`: a nudge that arrives
   mid-step was emitted by the `between` branch without its flag.
   Evidence: `sai-window.test.mjs` `// --- 1.` and `// --- 2.` (the ask stays in
   the window, the nudge keeps its flag through it).

S2. **A denied call was replayed in the owned shell and ran anyway.** FIXED in
   1.0.7. Two separate paths. `cliRecover` re-ran the refused command in the
   PowerShell session and returned `recovered: 'cli'`, so "Deny" produced
   output and the step carried on; and `commandPerm` returned `null` (no card)
   for any non-risky command while the owned CLI was up, so in Ask mode most
   commands never reached a card at all. `cliRecover` is gone, the
   short-circuit is gone, and an approval card that times out now resolves to a
   real deny instead of hanging the step.
   Evidence: `sai-window.test.mjs` source shapes ("the deny path no longer
   replays through the shell", "Ask mode asks about ordinary commands").

S3. **The newest tool result was truncated before the older ones.** FIXED in
   1.0.7. `workSet` cut the tail of the list, which is the result the next step
   actually works from, so the model re-ran a command it already had. Only the
   older results are shortened now, oldest first, 4 000 characters in one hard
   pass and then halving, and the newest stays whole.
   Evidence: `sai-window.test.mjs` `// --- 2.` and `// --- 3.`.

S4. **An assistant opening was thrown away on a follow-up question.** Related
   to the same window code. `toAnthMessages` shifted every leading fragment up
   to the first user turn, so after a compaction or a trim the model's own last
   answer went with it and the follow-up had no referent. An assistant opening
   is now kept, behind a synthetic "Earlier context from this chat, continued
   below." user turn; only a genuinely orphan `tool_result` still drops.
   Evidence: `sai-window.test.mjs` `// --- 4.`.

## Concurrency

S5. **One sub-agent in a batch blocked its siblings and the parent.** FIXED in
   1.0.7. `runCalls` only streamed a call group when the whole group was
   `task` calls; a `task` sitting next to a `read_file` was serialised, so the
   parent sat on the agent. Any group that contains a `task` streams now, the
   reads in that batch wait one step, and the agents are released together.
   Evidence: `runCalls` in `server/safeai.mjs`.

S6. **The save debounce was one global timer.** FIXED in 1.0.7. `saveTimer` /
   `saveTarget` were module-level, so a turn in one session cancelled the
   pending save of another, and the wrong session could be written. Both are
   per session (`s.saveTimer`) and every turn-path call site passes `s`. Delete
   and clear cancel that session's timer.
   Evidence: `sai-window.test.mjs` ("saves are per session").

S7. **The approval card queue was one global chain.** FIXED in 1.0.7. Two
   sessions asking at once queued behind each other and a card could be
   answered by the wrong session. `approvalChain` is now `approvalChains`, keyed
   by session id, and `askApproval` takes the id.
   Evidence: `sai-window.test.mjs` ("approvals are per session").

## Gateway

S8. **`Retry-After` was ignored on a 429.** FIXED in 1.0.7. The wait was a
   fixed backoff, so a "retry in 30 s" answer was retried in ~2 s and burned
   attempts. `ApiError` now carries `retryAfter`, parsed from `Retry-After` or
   `retry_delay` and capped at 300 s, and the wait honours it.
   Evidence: `sai-window.test.mjs` source shapes.

S9. **A 400 re-sent the identical body.** FIXED in 1.0.7. The repair path
   assumed something always changed (a dropped `tool_choice`, a different
   reasoning shape) and re-sent even when nothing had, costing a second
   rejection. The body is compared before and after now and the loop only
   continues on a real change.
   Evidence: `sai-window.test.mjs` ("a 400 only re-sends when the body changed").

## Cost and latency

S10. **The board sat second in the payload, right behind the system message.**
    FIXED in 1.0.7. Every message after a changed message has to be re-sent, and
    the board changes most steps, so the whole conversation was re-written each
    time. The board now rides last, after the working set and after the cache
    breakpoint.

S11. **The transcript was converted twice per step and the system prompt was
    rebuilt every step.** FIXED in 1.0.7. `chat` re-ran `apiMessages` on a list
    the caller had just built, and `systemPrompt` (≈8k of doctrine, plus a CLI
    prime) ran on every step of a turn. The converted wire form is passed in
    once and the prompt is built once per turn.

S12. **`websearch` and `guide` ran serially.** FIXED. They touch nothing on
    disk and need no approval, but were missing from `PARALLEL_TOOLS`, so each
    cost its own round trip.

S13. **Nudges repeated inside one turn.** FIXED. With S1 in place the drift,
    serial and task nudges no longer need to shout: the ask survives them, so
    each is capped at one per turn instead of two.

S14. **Thread pool left at the default 4.** FIXED. File IO and hashing on a
    busy step queue behind each other. Both spawn paths set
    `UV_THREADPOOL_SIZE: '16'`.

## Chat framing

S15. **A new chat resumed the previous chat's hunt** (RedWatch #38). FIXED in
    1.0.7, same shape as the RedWatch fix. The copied board started
    `boardMode = true`, so it was injected from the first step and any ask
    containing "hunt" armed the frame. The copy now starts inert (`carried`),
    and the first real ask decides: a bare continuation or a mention of the
    target the board names adopts it, anything else deletes it. Adopting re-arms
    the hunt as well. A first-turn question that names nothing runnable is
    answered as chat.
    Evidence: `sai-carry.test.mjs`, plus a live run on 1.0.7 in a scratch
    session: a fresh chat seeded from the Roblox board reported `carried: true,
    boardMode: false`; an unrelated question left no board file and no frame;
    `continue` in the same position gave `boardMode: true, hunt: true` and the
    "You are hunting, not reviewing" frame in `/api/prompt`.

S16. **A turn-shaped check needed a model call.** FIXED. `GET /api/prompt`
    returns the prompt the current turn would send plus the board and the frame
    flags, built by `systemPrompt()`/`boardMessage()` themselves, so it cannot
    drift from the turn. The carry proof above used it and cost two calls
    instead of a run.
## Gateway, cost

S17. **An out-of-credit answer re-sent the same model forever.** FIXED in 1.0.8.
    The hop that reacts to a dry balance asked `helperRoute()` for the next
    route, and with no `SAFEAI_FALLBACK_MODEL` set that is the *primary* model -
    the one that had just refused. The guard `!isHelperRoute(...)` could never
    trip (`isHelperRoute` is false whenever the fallback is empty), so the step
    loop re-sent the same dead call, one "Switched to Fable 5.2" note per
    second, and held the chat busy instead of parking. Seen on a CVE-Bench take:
    169 notes, turn busy with no worker left, no end.
    Fix: routes that just refused are recorded for five minutes and the hop only
    moves to a route that is not on that list; a successful answer clears the
    mark. With nothing else to try it throws at once and the existing quota
    handler parks the turn with "top up and say continue". Same shape in
    RedWatch (2.9.133) where the hop target is the fixed `redwatch-1` and the
    guard already compared routes.

S18. **A code fault in the request path was reported as a dropped connection.**
    FIXED in 1.0.9 (same shape as RedWatch 2.9.133). The catch that wraps a
    failed request rebuilt every non-`ApiError` as "The connection dropped",
    so a `ReferenceError` in this file read as a network fault: the retry ladder
    spent every attempt on the identical throw, the turn parked, and the relay
    looked guilty. The error name is kept now (`ReferenceError: x is not
    defined` instead of just `x is not defined`) and the retry still treats it
    as a dropped stream. Not reproducible here on demand, so the proof is the shape:
    RedWatch's identical defect threw `ctx is not defined` on every step and the
    trace read `Connection dropped` four times; this build carries the name
    through instead.