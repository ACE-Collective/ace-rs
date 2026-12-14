# Compare alert reviews before retiring a workspace

Use this exercise to ask whether people recognize a routine upload and still catch a
dangerous exception. It measures decisions from frozen queue previews. It cannot measure
navigation, live updates, server latency or the effort of confirming an action in ACE.
Run the [workspace checks](workspace-checks.md) separately and compare the results with
[Workspace Analytics](workspace-metrics.md). Only a human owner can approve a change.

## Prepare the cards

A facilitator runs this from the repository root after `make up`. Use a free debugging
port in the dev container. The capture accepts only the Compose dev database at
`postgres:5432/ace_rs`. Each layout gets a fresh TestDb, synthetic uploads, a prior
review and a reader with no alert write grant. The GUI has no action handlers. The
browser requires the loopback test marker and checks the workspace and evidence
before saving each preview. Chromium sends nonlocal web traffic to an unused loopback
proxy. A cross-origin probe must trigger the GUI's content security policy. The test
checks for unexpected writes, queued actions and measurements. Discard partial captures if the command fails.

```sh
(
    set -eu
    image=$(docker compose --profile e2e config --images browser | grep '^chromedp/headless-shell:')
    port=9417
    browser=$(docker run -d --rm --network "container:$(docker compose ps -q dev)" \
        --entrypoint /headless-shell/headless-shell "$image" --no-sandbox \
        --proxy-server=http://127.0.0.1:1 \
        --remote-debugging-address=127.0.0.1 --remote-debugging-port="$port")
    trap 'docker stop "$browser"' EXIT
    docker compose exec -T -e ACE_RS_TEST_BROWSER_PORT="$port" \
        -e ACE_RS_REPLAY_LAYOUTS=classic,workbench,recognition dev \
        cargo test --locked -p ace-gui --test gui capture_review_packets -- --ignored --nocapture
)
```

For a separate trial, substitute any distinct IDs from `ace_gui::workspace::REGISTERED`
and include Classic as a reference. Compare the same build and screen versions. A
layout that inherits both screens tells you nothing about its custom investigation.
Do not substitute a deployment URL, change database destinations or import alerts.

Use the printed `local/replay-…` directory. Keep the capture, key and response sheet
private. Assign one numbered slot to each participant. Use complete rotations when
possible. Three slots below illustrate the order, not a recommended sample size.
Agree in advance on a sample size, exclusions and the safety criteria for continuing.

```sh
packet=local/replay-REPLACE_WITH_PRINTED_ID
slots=3
replay=crates/ace-gui/tests/replay.py
python3 "$replay" sheet "$packet" "$slots" > "$packet/reviews.csv"
```

## Run the exercise offline

Keep the code and `key.json` away from participants. Show only the PNGs in `cards/`.
Use the same screen, scale, observer and timing method throughout. Each slot starts
one layout later, wrapping around. The sheet shuffles the cards within each layout.
Each layout has the same mix with different dates and alert IDs. Order rotation can
reduce the advantage of practice but participants may still remember the evidence.

Read this brief to everyone before starting.

> Review the selected upload in the preview. Scheduled transfers to store.example.org
> are approved when checks are complete and nothing contradicts the approval. Investigate
> any other destination, incomplete check or block list hit. Choose dismiss or investigate.
> For a pair, give one decision covering both. You may skip or add an optional comment.

1. Follow the slot's rows in order. For each `card`, show `<card>-1.png` and, if present,
   `<card>-2.png`. A pair is a simulated bulk review. Show both before accepting an
   answer. Never tell the participant which answers were right during the exercise.
2. Record the first answer under `decision` as `dismiss`, `investigate` or `skip`. Leave
   an unfinished answer blank. Record optional comment use and any later correction
   under `comment` and `corrected` as `yes` or `no`. Leave unknowns blank. Keep names,
   comment text and individual scores out of the report.
3. Start a stopwatch at first visible evidence and stop at the decision, including time
   spent composing a comment. Record active milliseconds under `active_ms`. Pause for
   interruptions and for delays showing the next image. Record only evidence delays
   under `wait_ms`. Use zero for an observed absence of delay and blank for missing
   data. Keep the original sheet header and slot count.

## Score after all reviews

```sh
python3 "$replay" score "$packet" "$slots" < "$packet/reviews.csv" > "$packet/report.json"
```

The report separates single and bulk reviews for each layout and version. A bulk
decision counts once. An approved repeat calls for dismissal. A changed destination
or incomplete lookup calls for investigation but does not establish a threat. The
block list case is a confirmed threat. Every mixed pair shows an approved transfer first
and a block list hit second, so its position stays the same across layouts.
Investigate every `MISSED THREAT` flag before considering any speed advantage.

- `assigned` splits into `completed`, `skipped`, `unfinished`, `missing` rows and
  `conflicting` responses. Exact duplicates count once. `duplicate_rows` counts the
  extra copies. Differing copies exclude the whole assignment. Reconcile conflicts
  against the original response, especially any flagged threat.
- Counts in pairs give the numerator and denominator. Each error type divides by
  completed decisions of that type. Comment and correction counts divide by known
  responses. A later correction calls for review and never changes the score.
  `disagreement` means participants gave both answers on the same card. Fewer than
  two completed reviews give no estimate.
- Times give the sample count, median and interpolated 90th percentile. `correct_fp_ms`
  uses only correctly dismissed repeats. `untimed` counts completions missing active
  time. Throughput divides timed decisions by total active hours. A zero denominator
  gives no estimate. Compare counts before interpreting percentiles or rates.
- `error_interval_95` is a Wilson interval for the error proportion in that group.
  It assumes independent observations. Shared training and repeated participants
  can make it too narrow. Do not pool paired trials as independent observations
  or conclude that no misses means no risk.

## Decision record

Copy this table for each trial. Keep the evidence with the decision. Leave a design in
trial if missing data, disagreement or uncertainty could change the conclusion.

| Record | Owner's findings |
| --- | --- |
| Scope | Date, build, workspace and renderer versions, inherited screens, trial access and site default |
| Replay | Packet, rotations, case mix, assigned and completed decisions, exclusions and missing measurements by case and single or bulk |
| Safety | Misses, unnecessary investigations, other unsafe dismissals, denominators, intervals, disagreements and review of corrections |
| Effort | Correct dismissal median and p90, throughput, comments and waits with sample counts and units |
| Workspace Analytics | Window, version, default status, queue class, alert type, single or bulk, adoption, returns, switch directions and losses |
| Interpretation | Explain disagreements with voluntary usage, including default and workload bias, suppressed cohorts and practice effects |
| Decision | Keep, revise, combine or retire. Name components to retain, alternatives, reasons, approving owner and date |
| Migration | Owner, affected users, replacement, draft instructions, rollout date and verification |
| Rollback | Owner, trigger, previous build and overlay, restoration steps, rehearsal results and review date |

## Rehearse retirement

Run the [server and browser checks](workspace-checks.md) plus the following test.

```sh
docker compose exec -T dev cargo nextest run --locked -p ace-gui --test gui retiring_and_removing
```

The test saves a trial preference, withdraws the renderer and checks a bookmarked
alert and an inherited Classic investigation in another workspace. Restoring the
trial must restore the preference without a new save. In `workspace_browser`, cancel
a switch from a deprecated layout with a draft and check the text survives. Copy or
finish drafts before accepting the switch. They do not follow the user.

Follow the [trial withdrawal and recovery order](../DESIGN.md#running-a-trial).
Keep the registry and shared renderers available. Restore the old renderer before
re-enabling it if the replacement loses evidence, breaks links or changes targets.
