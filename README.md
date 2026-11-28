# Vaultly

Vaultly is evolving from a local encrypted password-vault prototype into a multi-user, cross-device password manager. The current branch contains the existing browser vault, a new FastAPI service foundation, database models, account lifecycle endpoints, encrypted snapshot storage, design/security documentation, and container deployment scaffolding.

> **Security status:** This repository is an active development project, not an audited password manager. Do not store production credentials or payment data in it. The cloud API currently stores opaque encrypted payloads, but the production client-side Argon2id/DEK/Recovery-Key protocol and complete browser integration are not yet implemented.

## Product decisions

- Public multi-user registration.
- Separate Account Password and Master Password.
- Account Password authenticates the service account.
- Master Password unlocks the encrypted vault locally.
- Recovery Key is intended to recover the vault encryption key; it is not an email-based reset.
- Server stores encrypted vault snapshots, never plaintext records.
- First synchronization version uses revision-based conflict detection.

## Current implementation

### Existing browser client
- AES-256-GCM encryption using Web Crypto.
- PBKDF2-HMAC-SHA-256 with per-vault random salt.
- Five-minute inactivity lock.
- Random password generator using Web Crypto.
- Legacy plaintext import flow.
- Refined responsive dark interface and design tokens.
- Save feedback now follows successful local encrypted persistence.

The current browser prototype is still local-only and derives its encryption key directly from the Master Password. It does not yet use the planned DEK/KEK hierarchy or Recovery Key.

### Backend foundation
- FastAPI application.
- SQLAlchemy models for users, sessions, one-time auth tokens and encrypted vault snapshots.
- Argon2id account-password hashing.
- Email verification and account-password reset endpoints (SMTP required).
- Opaque server-side session tokens with HttpOnly cookies.
- CSRF token validation for state-changing endpoints.
- User-scoped vault reads/writes and optimistic revision checks.
- PostgreSQL container and API Dockerfile.

The API is a foundation, not a completed public service. Production rate limiting, Alembic migrations, robust email delivery, account deletion, device/session management and full integration tests remain launch requirements.

## Repository structure

- `index.html`, `style.css`, `app.js` — existing browser prototype.
- `backend/app/` — FastAPI service, models, schemas and security helpers.
- `backend/tests/` — backend security tests.
- `deployment/` — API Dockerfile and PostgreSQL Compose configuration.
- `docs/` — architecture, threat model, cryptographic design, database/API notes and launch checklist.
- `.env.example` — local configuration template.

## Run the existing browser prototype

Use a local HTTP server:

```bash
python -m http.server 8000
```

Open http://localhost:8000.

## Run the backend locally

From the repository root:

```bash
python -m venv .venv
# Windows:
.venv\\Scripts\\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r backend/requirements.txt
cd backend
uvicorn app.main:app --reload
```

The development API uses SQLite by default and creates its tables at startup. Health endpoint: http://localhost:8000/api/v1/health. Interactive API docs are available at http://localhost:8000/api/docs in development.

For local registration, verification email contents are printed by the development server when SMTP is not configured. Do not use this behavior in production.

## Run with Docker Compose

Copy `.env.example` to `.env`, replace the local database password, then run from the repository root:

```bash
docker compose --env-file .env -f deployment/docker-compose.yml up --build
```

The Compose file provides PostgreSQL and the API container. A public deployment still requires an HTTPS reverse proxy, real SMTP configuration, production secrets, a domain, migrations, monitoring, backups and edge rate limiting.

## Security architecture

Read:
- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Cryptographic design and implementation status](docs/cryptographic-design.md)
- [Database design](docs/database-design.md)
- [API outline](docs/api.md)
- [Public launch checklist](docs/launch-checklist.md)

The target cryptographic hierarchy is a random 256-bit DEK wrapped by a Master-Password-derived KEK (Argon2id), plus a separately wrapped DEK protected by a high-entropy Recovery Key. AES-GCM nonce uniqueness, authenticated metadata, versioned envelopes and migration test vectors are mandatory. This target protocol is documented but is not yet implemented in the browser client.

## Roadmap before public launch

1. Complete and independently review browser cryptography: Argon2id, DEK wrapping, recovery, versioned envelope and legacy migration.
2. Integrate account registration/login/verification/recovery UI with the API.
3. Integrate encrypted vault upload/download and conflict resolution.
4. Add Alembic migrations, rate limiting, email delivery hardening and account/session management.
5. Add API integration tests and browser end-to-end tests.
6. Add CSP, HTTPS deployment, backups/restore drills, monitoring and security review.
7. Complete accessibility, mobile, privacy and operational documentation.

## License

No license has been added yet. Do not assume the project is open for reuse until a license is selected.
