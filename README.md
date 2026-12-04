# alucoserveur

## Database setup

The API expects `users`, `houses`, and `reservations` tables in the PostgreSQL
database configured by `DATABASE_URL` (or `POSTGRES_URL`). For a new database,
open the Neon SQL Editor for that database, run the contents of `schema.sql`,
then restart the API. The statements are safe to run again if the tables and
index already exist.