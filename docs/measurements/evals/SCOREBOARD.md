# Eval scoreboard

## Runs

| Run | Harness | Model | Effort | Review mode | Commit | Self-judged | Pass | Recall | Act-on FPs | Verify exact | Verify keep/reject | Duration (s) | Tokens |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| verify-codex-gpt-6.3-astra-medium | codex | gpt-6.3-astra | medium | auto | a5597392aa | false | 1/5 | n/a | 0 | 91.3% | 100.0% | 644.9 | 4,038,997 |
| verify-claude-opus-5-5-medium | claude | claude-opus-5-5 | medium | auto | 67fff1b2ba | false | 1/5 | n/a | 0 | 82.6% | 91.3% | 742.7 | 65,742,797 |
| verify-agy-gemini-4-neon-medium | agy | gemini-4-neon-medium | medium | auto | 67fff1b2ba | false | 2/5 | n/a | 0 | 78.3% | 87.0% | 1652.6 | 2,173,748 |

## Per-case outcomes and judge decisions

### verify-codex-gpt-6.3-astra-medium (codex, model=gpt-6.3-astra, self_judged=false)

- `verify-clocks-duplicate` (trial 1, verify): **ok**: exact 100.0%, keep/reject 100.0%
- `verify-jsonb-stable` (trial 1, verify): **failed_grade**: exact 100.0%, keep/reject 100.0%
- `verify-scan-lock-order` (trial 1, verify): **failed_grade**: exact 100.0%, keep/reject 100.0%
- `verify-scheduler-waits` (trial 1, verify): **failed_grade**: exact 80.0%, keep/reject 100.0%
- `verify-yara-lock-order` (trial 1, verify): **failed_grade**: exact 80.0%, keep/reject 100.0%

### verify-claude-opus-5-5-medium (claude, model=claude-opus-5-5, self_judged=false)

- `verify-clocks-duplicate` (trial 1, verify): **ok**: exact 100.0%, keep/reject 100.0%
- `verify-jsonb-stable` (trial 1, verify): **failed_grade**: exact 83.3%, keep/reject 83.3%
- `verify-scan-lock-order` (trial 1, verify): **failed_grade**: exact 100.0%, keep/reject 100.0%
- `verify-scheduler-waits` (trial 1, verify): **failed_grade**: exact 80.0%, keep/reject 100.0%
- `verify-yara-lock-order` (trial 1, verify): **failed_grade**: exact 60.0%, keep/reject 80.0%

### verify-agy-gemini-4-neon-medium (agy, model=gemini-4-neon-medium, self_judged=false)

- `verify-clocks-duplicate` (trial 1, verify): **ok**: exact 100.0%, keep/reject 100.0%
- `verify-jsonb-stable` (trial 1, verify): **failed_grade**: exact 66.7%, keep/reject 83.3%
- `verify-scan-lock-order` (trial 1, verify): **ok**: exact 100.0%, keep/reject 100.0%
- `verify-scheduler-waits` (trial 1, verify): **failed_grade**: exact 80.0%, keep/reject 80.0%
- `verify-yara-lock-order` (trial 1, verify): **failed_grade**: exact 60.0%, keep/reject 80.0%
