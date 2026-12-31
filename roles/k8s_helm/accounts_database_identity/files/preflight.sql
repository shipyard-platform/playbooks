\set ON_ERROR_STOP on
\if :{?runtime_role}
\else
\set runtime_role 'accounts_runtime'
\endif
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '1s';

-- Emit object, identity, and privilege metadata only. Do not read business rows or query text.
SELECT s.system_identifier::text AS system_identifier,
       d.oid::text AS database_oid,
       d.datname AS database_name,
       current_setting('server_version') AS server_version,
       has_database_privilege('public', d.oid, 'TEMP') AS public_has_db_temp,
       has_schema_privilege('public', 'public', 'CREATE') AS public_has_schema_create
FROM pg_control_system() s
CROSS JOIN pg_database d
WHERE d.datname = current_database();

SELECT version, dirty
FROM public.schema_migrations
ORDER BY version;

SELECT r.rolname,
       r.rolcanlogin,
       r.rolsuper,
       r.rolcreatedb,
       r.rolcreaterole,
       r.rolreplication,
       r.rolbypassrls,
       r.rolinherit,
       COALESCE(
           ARRAY(
               SELECT g.rolname
               FROM pg_auth_members m
               JOIN pg_roles g ON g.oid = m.roleid
               WHERE m.member = r.oid
               ORDER BY g.rolname
           ),
           ARRAY[]::text[]
       ) AS member_of
FROM pg_roles r
WHERE r.rolname IN (:'runtime_role', :'auditor_role')
ORDER BY r.rolname;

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

SELECT r.rolname AS member_role,
       g.rolname AS granted_role,
       m.inherit_option,
       m.set_option,
       m.admin_option,
       pg_get_userbyid(m.grantor) AS grantor
FROM pg_auth_members m
JOIN pg_roles r ON r.oid = m.member
JOIN pg_roles g ON g.oid = m.roleid
WHERE r.rolname IN (:'runtime_role', :'auditor_role')
ORDER BY r.rolname, g.rolname;

SELECT pg_get_userbyid(d.defaclrole) AS defacl_owner,
       COALESCE(n.nspname, '<global>') AS schema_name,
       d.defaclobjtype AS object_type,
       d.defaclacl::text AS default_acl
FROM pg_default_acl d
LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
WHERE d.defaclnamespace = 0
   OR (n.nspname !~ '^pg_' AND n.nspname <> 'information_schema')
ORDER BY 1, 2, 3;

SELECT n.nspname AS schema_name, p.proname AS routine_name, p.oid
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
  AND p.prosecdef AND has_function_privilege(:'auditor_role', p.oid, 'EXECUTE')
ORDER BY 1, 2, 3;

COMMIT;
