-- The modules' first-byte tests of a file's type (PLAN.md decision 25) by name, in place of a column
-- each: `tests` maps each test the type step made (ace_sdk::takes::TypeTest) to whether it held. A
-- module or a site adds a test without a migration, and a row that lacks one the binary's modules
-- read is typed again where it is next needed (ace_core::type_step::kept).
--
-- The columns 0070, 0073 and 0095 added go. A row typed before this has no `tests`, which lacks
-- every test, so its file is typed again where it is next needed, as for each of those. Adding a
-- nullable column and dropping columns change the catalog only and rewrite no row.
ALTER TABLE store.file_types
    ADD COLUMN tests jsonb,
    DROP COLUMN is_pcap_file,
    DROP COLUMN has_onenote_header,
    DROP COLUMN is_java_class_file,
    DROP COLUMN has_xml_marker,
    DROP COLUMN is_eps_file,
    DROP COLUMN is_encoded_script,
    DROP COLUMN has_har_header,
    DROP COLUMN is_image,
    DROP COLUMN is_keylog_file;
