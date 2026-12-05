# Vaultly API v1

All routes use /api/v1.

- GET /health — service health.
- POST /auth/register — account email/password; sends verification email.
- POST /auth/verify-email — one-time verification token.
- POST /auth/login — sets HttpOnly session cookie and returns CSRF token.
- GET /auth/me — current account.
- POST /auth/logout — CSRF protected.
- POST /auth/forgot-password — generic response; sends account reset link if account exists.
- POST /auth/reset-password — consumes reset token and revokes sessions.
- GET /vault — returns encrypted snapshot and revision.
- PUT /vault — authenticated + CSRF; accepts expected_revision, crypto_version and encrypted_payload. Stale writes return 409.
- DELETE /vault — authenticated + CSRF.

The API must never receive plaintext vault records.
