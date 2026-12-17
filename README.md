# alucoserveur

## Database setup

The API expects `users`, `houses`, and `reservations` tables in the PostgreSQL
database configured by `DATABASE_URL` (or `POSTGRES_URL`). For a new database,
open the Neon SQL Editor for that database, run the contents of `schema.sql`,
then restart the API. The statements are safe to run again if the tables and
index already exist.

Run `prolongation.sql` to create or update the reservation prolongation table.
It includes `type` and `payer` boolean fields (both default to `false`).

The `prolongation.sql` file contains the SQL for the reservation extension
table. Run it after `users`, `houses`, and `reservations` exist. The API CRUD
routes for extensions are under `/api/prolongations`.