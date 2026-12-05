# Vaultly architecture

Vaultly separates account authentication from vault encryption. The account password authenticates access to synchronization. The Master Password unlocks the vault locally.

## Components
- Browser client: key derivation, encryption/decryption, UI and encrypted synchronization.
- FastAPI: account lifecycle, sessions, authorization, opaque envelope storage and revision checks.
- PostgreSQL: account metadata, token/session digests and encrypted vault bytes.
- Reverse proxy: HTTPS, security headers, request limits and edge rate limiting.
- SMTP: email verification and account-password reset.

## Target cryptographic hierarchy
1. Generate a random 256-bit Data Encryption Key (DEK) on the client.
2. Derive a Key Encryption Key (KEK) from the Master Password using Argon2id and a random per-vault salt.
3. Wrap the DEK with authenticated encryption and bind format metadata as associated authenticated data.
4. Encrypt vault data with AES-256-GCM and a fresh 96-bit nonce for every encryption under that key.
5. Generate a high-entropy Recovery Key and use a separate derived wrapping key for a second encrypted copy of the DEK.
6. Upload only the opaque envelope. The server must never receive plaintext Master Password, DEK or records.

The client cryptography is not yet integrated. Do not store real vault data on the service until that implementation and its test vectors are complete.

## Synchronization
The first version stores one encrypted snapshot per user. expected_revision enables optimistic concurrency control. A stale update returns HTTP 409; the client must resolve it without silently overwriting the newer snapshot.

## Metadata exposure
The service can see account email, request/IP metadata at the hosting layer, payload size, revision and update time. Zero-knowledge does not mean metadata-free.

## Deployment
Use HTTPS, least-privilege DB credentials, managed secrets, encrypted backups, strict CSRF/origin checks, edge rate limits, dependency scanning, monitoring and tested restore procedures. Production schema changes must use Alembic migrations.
