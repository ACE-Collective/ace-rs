# Add health probe helper

Adds `fetch_health` and `is_healthy_status` helpers.

## Merge danger

- **Door:** two-way. Reverting removes the new helper file.
- **Blast radius:** health checks using `fetch_health`.
