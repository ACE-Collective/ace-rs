-- One more fact of a file's type (PLAN.md decision 25): whether ace3's is_keylog_file holds on its
-- first 4096 bytes (ace_mod_files::checks::is_keylog_file), the test ace3's tls_keylog module makes
-- before it reads anything. With it tls_keylog declares that it takes only key logs, and isn't
-- queued on every file.
--
-- NULL in a row typed before this: the core reads such a row as no type at all
-- (ace_core::type_step::facts_of), so the file is typed again where it is next needed, as for 0073's.
ALTER TABLE store.file_types ADD COLUMN is_keylog_file boolean;
