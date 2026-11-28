# Vaultly — Local-first encrypted password manager

Vaultly is a browser-based password manager prototype. This branch replaces the simulated QR sign-in with a local master-password vault and encrypts vault records before writing them to browser storage.

## Current security design

- **Encryption at rest:** AES-256-GCM through the browser Web Crypto API.
- **Key derivation:** PBKDF2-HMAC-SHA-256 with a per-vault random 16-byte salt and 600,000 iterations.
- **Authenticated encryption:** a fresh random 96-bit IV is generated for each vault save.
- **Master password:** never written to localStorage. The derived non-extractable key is kept in memory only while the vault is unlocked.
- **Auto-lock:** the vault locks after five minutes without pointer, keyboard, or touch activity.
- **Password generation:** uses \`crypto.getRandomValues\` with rejection sampling to avoid modulo bias.

## Important limitations

This is a **local browser vault prototype**, not a complete audited password manager.

- There is no account recovery. If the master password is lost, encrypted vault contents cannot be recovered.
- Browser extensions, malicious scripts running on the same origin, compromised devices, and browser profile access remain relevant threats.
- The vault is stored per browser profile and website origin. It does not synchronize across devices.
- The five-minute inactivity lock is a usability safeguard, not protection against a compromised browser session.
- Do not store real payment-card or other highly sensitive information until the application has undergone a security review and testing.
- PBKDF2 is used because it is available in Web Crypto across modern browsers; a future version can evaluate a memory-hard KDF such as Argon2id.

## Existing demo data

The previous version stored a JSON vault in \`localStorage\` under the key \`vaultly\` without encryption. On first setup, you can explicitly select **Import my previous Vaultly demo items**. The migration encrypts the imported items and removes the legacy plaintext key only after the encrypted vault has been saved successfully. If you do not select import, the legacy key remains in the browser and should be removed manually after you have confirmed you no longer need it.

## Run locally

Use a local HTTP server rather than opening the HTML file directly:

\`\`\`bash
python -m http.server 8000
\`\`\`

Then open http://localhost:8000. Web Crypto requires a secure context; localhost is treated as secure by modern browsers.

## Project files

- \`index.html\` — application structure and master-password screen.
- \`style.css\` — interface styling.
- \`app.js\` — vault state, encryption, password generator, and UI behavior.

## Next engineering steps

1. Add automated tests for encryption/decryption, wrong passwords, corrupted ciphertext, and migration.
2. Review all DOM rendering paths for injection risks and add a Content Security Policy.
3. Add encrypted export/import with explicit user confirmation.
4. Add a documented threat model and conduct an independent security review.
5. Consider a carefully designed sync backend only after the local cryptographic design is tested.

## References

- [MDN: Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)
- [MDN: SubtleCrypto.deriveKey](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/deriveKey)
- [MDN: SubtleCrypto.encrypt](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/encrypt)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html)
