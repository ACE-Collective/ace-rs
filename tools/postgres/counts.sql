-- Every table's exact row count in the connected database, one `schema.table|count` per line, in a
-- fixed order: run before a dump and after its restore (README.md, *Moving the database to a new
-- major version*) and diff the two. Run with psql -At.
select table_schema || '.' || table_name || '|' ||
       (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text
from information_schema.tables
where table_type = 'BASE TABLE' and table_schema not in ('pg_catalog', 'information_schema')
order by 1;
