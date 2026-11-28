# Database design

- users: UUID, unique normalized email, Argon2id account password hash, email_verified, is_active, created_at.
- sessions: user_id, token_hash, csrf_hash, created_at, expires_at, revoked_at. Raw tokens are never persisted.
- auth_tokens: user_id, token_hash, purpose, expires_at, consumed_at. Used for one-time email verification and account reset.
- vaults: unique user_id, opaque encrypted_payload bytes, crypto_version, revision, updated_at.

One vault per account initially. The API derives ownership exclusively from the authenticated session; it never accepts a user_id for vault reads/writes.
