# Accounts database identity preflight

Run `files/preflight.sql` against the verified Accounts database with psql
and `-v auditor_role=<existing audit login>`. Use the authorized database
inspection connection. The script runs in a read-only transaction and emits
object names, role policy bindings, and selected effective privileges. It
does not inspect business rows or connection secrets.

Use the output to compare the live schema with the Accounts workload's SQL
dependencies. The inventory is repeatable and needs no rollback. It does
not provision identities or serve as proof of audit isolation. Before
cutover, verify the complete effective grants and authenticate using the
actual audit and Accounts identities in the isolated environment.

The staging fragment `files/rls-permissions.sql` maps the 12 existing RLS
tables to statement-specific policies for the supplied Accounts login.
It was derived from Accounts `internal/store`, including finance row
locks and network team upserts that require UPDATE. The application
continues to authorize each request. Apply once to an isolated database
with `-v runtime_role=<dedicated login>`. A duplicate policy or missing
RLS table rolls back the transaction.

This fragment excludes non-RLS relations, sequences, routine permissions,
credential provisioning, and the absent MFA reset table. It is not a
complete runtime grant set or a production cutover entrypoint.
