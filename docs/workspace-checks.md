# Before widening a workspace trial

Run both checks on the build you plan to offer. Start in the repository root with
`make up`. The tests create their own users, alerts and database. The browser scripts
refuse to log in unless the server is on loopback and returns the GUI test router's
`/__workspace_fixture` marker. Never point them at an analyst queue.

Before retiring a trial, [replay matched reviews and record the decision](workspace-replay.md).

## Check the server

```sh
docker compose exec -T dev cargo test --locked -p ace-gui --test gui workspaces::contract -- --nocapture
```

Read the output for Classic and every entry in `ace_gui::workspace::REGISTERED`.
Check the queue, preview and investigation against the proposed design. A renderer
is the code that draws one screen. An absent override uses Classic. For example,
Recognition uses its own queue and preview and inherits Classic's investigation.
A missing workspace, skipped screen or unexpected fallback blocks promotion.

The fixture puts a blocked destination among scheduled uploads with the same title.
The preview must show the detection. Only the approved repeat may gain the new
decision and comment. A reader replaying the confirmation must get a refusal.
A rejected comment must leave the draft available and the alert unchanged.
The open investigation must show the new owner and stop after session expiry.

## Check the browser

Use a free debugging port on the dev container's loopback. The browser checks share
one Chromium instance, so run them in sequence.

```sh
(
    set -eu
    image=$(docker compose --profile e2e config --images browser | grep '^chromedp/headless-shell:')
    port=9422
    browser=$(docker run -d --rm --network "container:$(docker compose ps -q dev)" \
        --entrypoint /headless-shell/headless-shell "$image" --no-sandbox \
        --remote-debugging-address=127.0.0.1 --remote-debugging-port="$port")
    trap 'docker stop "$browser"' EXIT
    docker compose exec -T -e ACE_RS_TEST_BROWSER_PORT="$port" dev \
        cargo test --locked -p ace-gui --test gui browser -- --ignored --nocapture --test-threads=1
)
```

| Test | What must pass |
| --- | --- |
| `contract_browser` | In every workspace the shortcut leaves a draft alone. Review, cancel and confirm the routine upload. With [measurements](workspace-metrics.md) on, the investigation and decision share a review and name the renderer. With them off, the same decision and comment persist without measurements. |
| `workspace_browser` | Switch during review, decline and accept the warning, then return to Classic. Switching never confirms a decision. |
| `commonalities_browser` | In every trial, expand a group and hover over filled, missing and linked squares. They remain distinct after the queue refreshes in a narrow window. |
| `workbench_browser` | Saved views open from the sidebar. Ticking the current alert keeps its marker visible while typing. Live changes preserve the draft, a stale decision cannot submit, and a partial bulk failure leaves only the unresolved selection. |
| `triage_browser` | Open a saved queue by keyboard. A late preview must leave the new selection in place. Check the exact confirmed ID and comment, advancement, the result inspector and return to the queue. |
| `console_browser` | Expand a rule, search by keyboard and switch between investigations under a single stream limit. Check the filtered live tree. A new match during review must stay unchecked and an ownership conflict must leave only the unresolved alert checked. |
| `casefile_browser` | Expand a row and refresh it. Switch rows, try a stale confirmation and open the report. Check the lookup after a live result. Return to the queue and verify the saved targets, comment and separate review counts. |
| `pulse_browser` | Drag across a late arrival, then set the same dates by keyboard. The same alerts remain after refresh. Check both alerts, compare their events, pin two findings and copy the handoff. Revoking read access prevents another copy. |
| `recognition_browser` | Cancelling a category change preserves the draft. Open alerts do not count as analyst decisions. Contradictory evidence blocks confirmation until the analyst reviews the change. |

Record the commit, per-screen renderers, test results and any omissions with the
trial decision. Add a browser check for any interaction the shared checks cannot
exercise. Resolve failures before [expanding access](../DESIGN.md#running-a-trial).
