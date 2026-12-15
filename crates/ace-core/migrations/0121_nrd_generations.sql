-- Atomic, generation-based publication for the newly registered domains list (#253).
--
-- Leaves migration 0039's `nrd.domains` intact and readable without rewriting it in place.
-- Readers resolve `nrd.state.active_generation_id` and membership in one statement, falling back
-- to `nrd.domains` while `active_generation_id IS NULL` (before the first generational rebuild, or
-- when a test populates `nrd.domains` directly).

CREATE TABLE nrd.generations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    status text NOT NULL DEFAULT 'building'
        CHECK (status IN ('building', 'published', 'retired', 'abandoned')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz,
    retired_at timestamptz,
    abandoned_at timestamptz,
    cleaned_at timestamptz,
    cleanup_cursor text
);

-- Lookup of generations eligible for reclamation (retired/abandoned not yet cleaned, or stale
-- building writers).
CREATE INDEX nrd_generations_cleanup_idx
    ON nrd.generations (status, updated_at, id)
    WHERE cleaned_at IS NULL;

-- Domains belonging to each generation, uniquely keyed on (generation_id, domain). No foreign key
-- to `nrd.generations` so bulk loads of millions of rows avoid per-row RI trigger checks;
-- `ace_core::nrd` validates the generation row once per batch and drains all domain rows before
-- marking a generation cleaned.
CREATE TABLE nrd.generation_domains (
    generation_id bigint NOT NULL,
    domain text NOT NULL,
    attempt_id bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (generation_id, domain)
);

-- Small range index so discarding a failed feed stream attempt skips pages written by earlier
-- feeds and generations without B-tree insert overhead across millions of happy-path rows.
CREATE INDEX nrd_generation_domains_attempt_brin
    ON nrd.generation_domains
    USING brin (generation_id, attempt_id)
    WITH (pages_per_range = 32, autosummarize = on);

ALTER TABLE nrd.state
    ADD COLUMN active_generation_id bigint NULL REFERENCES nrd.generations (id);
