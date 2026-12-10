# ICM

ICM is deployed as a web application with a dedicated API and PostgreSQL schema.

## Production components

- Frontend: `mic2-web/` (Vite + React). Render builds this directory and publishes `mic2-web/dist`.
- Backend: `backend/mic2-server.js`. Render runs the migration runner before starting the API.
- Database: PostgreSQL schema `mic2`; schema changes are maintained in `backend/migrations/`.

## Local development

Frontend:

```bash
cd mic2-web
npm install
npm run dev
```

Backend:

```bash
cd backend
npm install
npm start
```

## Configuration

Configure secrets and connection settings as environment variables in the deployment environment. Do not commit real `.env` files or credentials.

The backend requires `DATABASE_URL` and `JWT_SECRET`. Configure `CORS_ORIGIN` for the deployed frontend origin. Optional token lifetime settings are read from the backend environment.

## Database migrations

The startup command runs `mic2-migrate.js` before `mic2-server.js`. Migrations are read in filename order, protected by a PostgreSQL advisory lock, and applied transactionally. The runner records checksums in `mic2.schema_migrations`, skips migrations already applied with the same checksum, and stops if an applied migration has been modified.

Never edit an already-applied migration. Add a new migration for every schema change.

## Administrator maintenance

Use `mic2-create-admin.js` only for initial administrator provisioning and `mic2-reset-admin-password.js` for an authorized password reset. Supply temporary credentials through environment variables; never commit them.
