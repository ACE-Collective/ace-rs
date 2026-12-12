# Add normalize_tag helper

Adds a pure `normalize_tag` helper with unit tests covering whitespace and blank inputs.

## Merge danger

- **Door:** two-way. Reverting removes the new helper file.
- **Blast radius:** callers of `normalize_tag`.
