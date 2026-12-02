# VAULTLY — Implementation Roadmap

## Phase 0 — Product reset and repository safety
- Keep all work on codex/vaultly-development.
- Preserve main unchanged.
- Replace password-manager branding and navigation with the security-toolkit product.
- Mark old password-manager backend as legacy and do not expose it.
- Add product, tool catalogue, architecture and security documents.

## Phase 1 — Static toolkit MVP
- Responsive application shell and searchable tool directory.
- Tool registry with categories and honest status labels.
- Implement browser-local: SHA-2 hash, Base64, URL encode/decode, JWT decode, password generator, IPv4 subnet calculator, JSON formatter, regex tester.
- Copy, reset, input validation, empty states and accessible keyboard navigation.
- Unit tests for parsing and boundary conditions.
- GitHub Pages deployable without API or database.

## Phase 2 — Engineering foundation
- Migrate UI to React + TypeScript + Vite if the static prototype validates the product.
- Add shared design system, routing, tool schemas and test harness.
- FastAPI v2 service skeleton, OpenAPI contract, typed API client.
- CI for frontend tests/build, backend tests and dependency checks.
- Remove or archive password-manager API only after confirming no required data or functionality depends on it.

## Phase 3 — Passive network and web intelligence
- DNS, RDAP/WHOIS, IP metadata, TLS certificate and HTTP security-header inspection.
- Provider abstraction, attribution, caching, quotas and timeouts.
- SSRF-resistant target handling and egress restrictions.
- Integration tests with mocked providers; live provider tests opt-in.

## Phase 4 — OSINT and threat intelligence
- Domain posture checks (SPF, DKIM discovery, DMARC, MX).
- IOC enrichment for IPs/domains/hashes.
- CVE explorer with trusted feeds and freshness metadata.
- Local metadata inspection and log parsing with strict size limits.
- Privacy disclosure for external lookups.

## Phase 5 — Advanced learning and analysis
- YARA authoring helper and safe sample rules.
- PCAP analysis in isolated, resource-limited workers.
- Synthetic-data learning labs and guided challenges.
- Optional saved reports and user preferences.

## Phase 6 — Production readiness
- Threat model review and abuse-case testing.
- SAST, dependency scanning, secret scanning, DAST on staging.
- Rate-limit and SSRF regression tests.
- Accessibility and responsive QA.
- Backups/restore only if persistent user data exists.
- Operational monitoring, incident response and privacy policy.
- Independent security review before promoting to production.

## Definition of done for each tool
- Tool specification and execution mode documented.
- Input validation and output handling tested.
- Clear limitations and provider attribution.
- No accidental transmission of local-only inputs.
- Timeouts, payload limits and graceful errors.
- Keyboard/mobile usability.
- Status label reflects actual implementation and test state.
