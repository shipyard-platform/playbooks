\set ON_ERROR_STOP on
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '1s';

-- Emit object and privilege metadata only. Do not read business rows or query text.
SELECT n.nspname AS schema_name, c.relname AS relation_name,
       c.relrowsecurity AS rls_enabled, c.relforcerowsecurity AS rls_forced,
       pg_get_userbyid(c.relowner) AS owner
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
ORDER BY c.relname;

SELECT schemaname, tablename, policyname, roles, cmd, permissive
FROM pg_policies
WHERE schemaname = 'public'
ORDER BY tablename, policyname;

SELECT n.nspname AS schema_name, c.relname AS relation_name, a.attname AS column_name,
       privilege.kind AS privilege
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
CROSS JOIN (VALUES ('INSERT'), ('UPDATE'), ('REFERENCES')) AS privilege(kind)
WHERE c.relkind IN ('r', 'p', 'v', 'f')
  AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
  AND has_column_privilege(:'auditor_role', c.oid, a.attnum, privilege.kind)
ORDER BY 1, 2, 3, 4;

SELECT nspname AS schema_name
FROM pg_namespace
WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'
  AND has_schema_privilege(:'auditor_role', oid, 'CREATE')
ORDER BY 1;

SELECT n.nspname AS schema_name, p.proname AS routine_name, p.oid
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
  AND p.prosecdef AND has_function_privilege(:'auditor_role', p.oid, 'EXECUTE')
ORDER BY 1, 2, 3;

COMMIT;
