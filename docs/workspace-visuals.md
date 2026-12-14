# Compare a workspace with its prototype

Review the design alongside the behavior checks before opening a trial or widening
access. For every screen the workspace supplies, compare the reference, the base
branch and the proposed build at the same viewport, text size and theme. Use only
synthetic alerts. If the prototype contains private data, publish a specimen with
invented values and describe the differences. Keep the demo controls and data out
of the GUI.

## Capture the running GUI

Start with `make up`. Run this from the repository root with a free debugging port
on the dev container's loopback. The tests run one at a time against their own
databases. They sign in, switch workspaces and wait for each alert to load before
capturing it. Omit `ACE_RS_WORKSPACE_SHOTS` to run the checks without writing images.

```sh
(
    set -eu
    image=$(docker compose --profile e2e config --images browser | grep '^chromedp/headless-shell:')
    port=9219
    browser=$(docker run -d --rm --network "container:$(docker compose ps -q dev)" \
        --entrypoint /headless-shell/headless-shell "$image" --no-sandbox \
        --remote-debugging-address=127.0.0.1 --remote-debugging-port="$port")
    trap 'docker stop "$browser"' EXIT
    docker compose exec -T -e ACE_RS_TEST_BROWSER_PORT="$port" \
        -e ACE_RS_WORKSPACE_SHOTS=/workspace/local/screens dev \
        cargo nextest run --locked -p ace-gui --test gui --run-ignored only -j1 \
        workbench_browser console_browser triage_browser casefile_browser recognition_browser commonalities_browser pulse_browser
)
```

Keep each build's `local/screens` directory separate. For a base branch without
capture support, apply the capture calls to its browser tests and leave its
assertions and production code intact. The fixtures fix alert order, evidence
and targets by role. Each run generates new UUIDs and records review times on the
database clock. Compare the selected rows and decision text across runs. Check
the full ID against the selected alert within each run.

## What to review

Compare the light and dark desktop captures at 1440 by 900 CSS pixels with a
device scale factor of 1. Hide the name and check whether the design is still
recognizable. Record the commit, renderer versions, reference, screenshots and
intentional differences in the PR.

| Screen | What to compare |
| --- | --- |
| Classic and fallback | Check the Classic queue before and after. Open an investigation from Recognition and visit Administration. Both should use Classic. |
| Workbench queue | Select New sender domain and tick Payment link. Check the navy header, teal tab, saved views and separate scroll areas. The selected row has a left edge. Only the checked row has a check mark. |
| Commonalities | In each trial, expand a group. Compare the filled, missing and outlined squares before and after refresh. The grid scrolls inside the queue. |
| Workbench investigation | Open Unusual delivery time and its failed lookup. Check the evidence panels, tree, owner, disposition and result. Check a result added through the live stream. |
| Triage | Compare prototype A with the Mail saved view. Check the pale sidebar, compact rows, indigo edge on New sender domain, checkmark on Payment link and the trigger in the reading pane. Open Unusual delivery time and compare the tree beside the failed lookup. At narrow widths, collapse Views first and keep the reading pane reachable below the queue. |
| Console | In prototype C arrange by rule. Compare the mail-delivery header, New sender domain as the current row and Payment link as the only checked alert. Open the command palette. Check the active tab and the type filter beside the tree on Unusual delivery time before and after the DNS result. With enlarged text the table stacks above the tree. |
| Casefile | In prototype B and the trial, expand New sender domain. Check the warm background, teal controls, facet counts and trigger beside the key observable. Open Unusual delivery time and expand the failed domain lookup. Check its position when the DNS result arrives. At narrow widths the decision panel follows the tree. |
| Recognition | Compare the recurring upload, changed destination and late detection. Check the indigo header, category counts, prior decisions, analyst explanation and changed fields. The warning precedes the history. |
| Pulse | Compare the 02:00 to 08:00 UTC scale and the 05:30 to 06:30 highlight. Check the late sender event before the upload, followed by the two arrivals in reverse order. Match both pins and source links in the handoff. |
| Confirmation | Open the review with a draft. A contradictory detection must leave the target and draft visible, disable confirmation and explain why. Cancel, review the update and check the saved ID and comment after explicit confirmation. |

At 390 pixels with a 24 pixel default font, check wrapping, scrolling and access
to the review controls. Check keyboard focus, loading, empty, failure and disabled
states. Read the labels and symbols without relying on color. Check system, high
contrast and Halloween themes too.

For each future trial, add equivalent states to its browser test. Assert computed
colors and geometry after a refresh or live replacement. Disable the renderer's
stylesheet in Chromium and verify that the test fails. Resolve unexpected
differences before using the trial to compare review behavior.
