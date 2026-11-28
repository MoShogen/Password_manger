# Cryptographic design — target and status

The client creates a versioned envelope containing algorithm identifiers, Argon2id parameters and salt, AES-GCM nonce/ciphertext, a Master-Password-wrapped DEK and a separate Recovery-Key-wrapped DEK.

The DEK encrypts vault contents. The Master Password derives a KEK that wraps the DEK, allowing Master Password rotation without re-encrypting every vault record.

AES-GCM requires nonce uniqueness for each key. Generate a fresh random 96-bit nonce for every encryption and never reuse a nonce under the same key. Use separate nonces for vault ciphertext, DEK wrapping and recovery wrapping.

The Recovery Key is generated client-side, displayed once and confirmed by the user. Account-password reset does not recover the Master Password or Recovery Key.

## Current status
The legacy browser client still uses PBKDF2 + AES-GCM directly. The target Argon2id/DEK/recovery protocol is documented but not implemented. The API stores opaque envelopes and does not decrypt them. Do not migrate real user vaults until client migration and recovery are tested.

## Required tests
Fixed vectors for KDF, wrapping, AAD and envelope parsing; wrong passwords/recovery keys; tampering and truncation; unsupported versions; nonce discipline; parser fuzzing; browser-memory review; independent cryptographic review.
