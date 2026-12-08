# Differences from ace3's reference dumps

`tests/reference.rs` runs `javascript_deobfuscation` through the sandbox tool runner (`node /opt/js-deobfuscator/harness.js`, PLAN.md 8.8) on each input `tools/ace3/dumps/reference/` has a dump for, skipping `dropper.js.celery_timeout` (which exercised the removed Celery/scanner-pool timeout path; tool timeout is covered by `javascript_deobfuscation_reports_tool_timeout`). ace3's dumps were answered by running its Docker scanner image as its Celery manager ran it, with inputs mounted under `/js-deobfuscator/input/<job_id>/` and the harness installed at `/opt/app/harness.js`. Both results go into the normal form `ace_testkit::reference` describes, and the test fails on any difference this table doesn't list, or on a row that no longer matches anything. The dumps were made with ace3 at commit 6f0db92e.

| Dumps | Path | Why |
|---|---|---|
| `*` | `/observables/file:deobfuscated-*/sha256` | `harness.js` writes `// source: <input_path>` on line 2 of `deobfuscated.js`. ace3 passed `/js-deobfuscator/input/<job_id>/<name>` inside its scanner container; ace-rs runs the harness as a sandbox tool and normalizes that comment to the observable's alert path (and error traces refer to `/opt/js-deobfuscator/harness.js` instead of `/opt/app/harness.js`). Every reconstructed statement and extracted blob matches byte for byte. |
| `*` | `/observables/file:deobfuscated-*/size` | Same as above: 60 bytes shorter without the `/js-deobfuscator/input/<job_id>/` prefix, plus 12 bytes where an error stack trace names `/opt/js-deobfuscator/harness.js` instead of `/opt/app/harness.js` (and 1 byte on `dropper.js.tagged`, whose alert path is `dropper.txt` rather than `dropper.js`). |
| `ace-rs/js/*` | `/details/stdout` | When a script throws during execution, V8's stack trace names the installed harness path: `file:///opt/js-deobfuscator/harness.js` in the sandbox pool instead of `file:///opt/app/harness.js` in ace3's scanner image. |
| `ace-rs/js/*` | `/error` | Same V8 stack trace path (`/opt/js-deobfuscator/harness.js` vs `/opt/app/harness.js`). |
| `ace-rs/js/*` | `/summary` | Same V8 stack trace path in the `failed: ...` summary derived from `/error`. |
| `ace-rs/web/scripts.html.inline_0` | `/analyzed/tags/js` | A dump of a file another module wrote (`run_module.py --dump-file`) records the file's tags after the run as its input's, so the `js` tag this module gave the script reads, on ace3's side, as one it already had. Both give it: ace3's `observable_after` holds `js`. |

phishkit_analyzer's rows are in `phishkit_differences.md`, beside this file.
