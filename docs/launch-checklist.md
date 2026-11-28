# Public launch checklist

- [ ] Implement and review client Argon2id + DEK + recovery cryptography.
- [ ] Integrate account and vault UI with API.
- [ ] Add Alembic migration workflow and run migrations at deploy.
- [ ] Configure SMTP and test token delivery, expiry and abuse controls.
- [ ] Set production secrets and COOKIE_SECURE=true.
- [ ] Configure HTTPS reverse proxy, HSTS, CSP, frame restrictions and request limits.
- [ ] Add edge rate limiting to auth endpoints.
- [ ] Add API integration and browser E2E tests.
- [ ] Run dependency, SAST, DAST and independent security review.
- [ ] Configure encrypted backups and test restoration.
- [ ] Add account deletion, session management, privacy policy, terms and incident response.
- [ ] Verify logs never contain passwords, tokens, recovery secrets or plaintext vault data.
