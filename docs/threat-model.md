# Vaultly threat model (initial)

## Assets
Account identity and sessions; Master Password and Recovery Key; DEK/KEK and plaintext records in client memory; encrypted vault envelope and account metadata.

## Trust boundaries
Browser/device ↔ internet ↔ API ↔ PostgreSQL. A compromised web origin can serve malicious JavaScript and steal secrets at unlock time. The API is not trusted with plaintext but can deny service, delete ciphertext or expose metadata.

## Threats and controls
- Database theft: Argon2id account-password hashes and client-encrypted vault payload.
- Session theft: random opaque session token, stored token digest, HttpOnly/SameSite cookie, expiry and revocation.
- CSRF: SameSite cookies and CSRF token verified against a server-side digest.
- Cross-account access: vault queries are scoped to authenticated session user; no client-supplied owner ID.
- Concurrent writes: revision check and HTTP 409.
- Email enumeration: generic registration and reset responses.
- Malicious hosting or dependency supply chain: residual risk; mitigate CSP, pinned dependencies, controlled releases and security review.
- Compromised device, keylogger or malicious extension: outside server-side encryption protection.

## Public-launch gaps
Client Argon2id/DEK/recovery implementation and independent review; API/browser tests; rate limiting; SMTP setup; TLS/CSP; account deletion and session management; encrypted backup/restore drill; penetration test.

This is an initial engineering threat model, not a security certification.
