# VAULTLY — Security Model and Safe-Use Policy

## Trust boundaries
- Browser-local utilities process user input locally unless explicitly stated otherwise.
- The API is a trusted execution boundary but must treat every request and target as untrusted.
- Third-party intelligence providers receive only the fields required for a lookup; disclose the provider and data transfer before use.
- Saved reports are optional and must have clear retention and deletion controls.

## Required controls
- HTTPS in deployed environments.
- Strict input validation, output encoding and content security policy.
- Request size limits, timeouts, concurrency limits and rate limiting.
- Secret management outside source control.
- Dependency pinning and automated vulnerability checks.
- Structured logs must exclude passwords, tokens, full user documents and sensitive raw payloads.
- CORS allowlist; no wildcard credentialed CORS.
- SSRF protection for every server-side URL/domain fetch: resolve and validate all A/AAAA records, reject private/loopback/link-local/reserved/multicast/metadata ranges, revalidate after redirects, limit redirects, pin validated destinations where feasible, and defend against DNS rebinding.
- Egress restrictions for server workloads.
- Authentication and proof of asset control before any future active assessment.
- Auditable scope, quotas and kill switches for active jobs.

## Safe-use policy
Vaultly is for learning, defensive analysis and authorized security work. The default product is passive and local-first. Do not implement anonymous arbitrary port scanning, exploitation, brute-force, credential stuffing, stealth, persistence or evasion features.

## Tool-specific caveats
- JWT Inspector decodes claims; it does not validate signatures.
- Hashing is not encryption and does not make weak passwords safe.
- Base64 and URL encoding are reversible representations, not encryption.
- Password strength estimates are heuristics, not proof of resistance.
- IP geolocation and reputation are approximate/provider-dependent.
- HTTP header checks are partial observations, not a full security audit.
- DNS records can be stale, cached or provider-dependent.
- A missing reputation result does not mean an indicator is safe.

## Privacy defaults
- No analytics by default in the MVP.
- Local tools do not transmit inputs.
- Remote tools disclose what is sent and to which provider.
- Do not retain lookup input/output unless the user explicitly saves a report.
- Provide a clear delete path for saved reports and account data if accounts are later added.

## Release gate
A tool is not marked Available until it has validation, tests, error handling, documented limitations, privacy review and a security review appropriate to its execution mode.
