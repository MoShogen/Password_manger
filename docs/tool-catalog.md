# VAULTLY — Tool Catalogue

This catalogue separates the planned platform breadth from the initial working release.

## Core modules\n- **Password Manager (local MVP):** AES-256-GCM encrypted vault, PBKDF2-HMAC-SHA-256 key derivation (600,000 iterations), random salt/IV, localStorage ciphertext, CRUD, search, clipboard copy and five-minute auto-lock. No recovery key, sync or independent audit; do not treat as production-ready.\n\n## Browser-local tools (MVP)
| Tool | Inputs | Output | Implementation / limitation |
|---|---|---|---|
| Hash Generator | Text or file (later) | SHA-256, SHA-384, SHA-512 | Web Crypto; hashing is not encryption |
| Base64 | UTF-8 text | Encoded / decoded text | Browser APIs; Base64 is not encryption |
| URL Encoder | Text / URL component | Encoded / decoded value | encodeURIComponent / decodeURIComponent |
| JWT Inspector | JWT string | Header and payload JSON, timestamps | Decode only; signature, issuer and audience are not verified |
| Password Generator | Length and character sets | Random password | crypto.getRandomValues; avoid Math.random |
| IPv4 Subnet Calculator | IPv4 address and CIDR | Network, broadcast, range, usable count | IPv4 only; validate octets and prefix |
| JSON Formatter | JSON text | Pretty JSON or validation error | Local parsing; no data upload |
| Regex Tester | Pattern, flags, sample text | Matches and capture groups | JavaScript RegExp semantics, not PCRE |

## Network tools (backend/API phase)
| Tool | Inputs | Output | Safety boundary |
|---|---|---|---|
| IP Intelligence | Public IP | ASN, provider, approximate region, reputation links | Third-party data can be inaccurate; disclose provider |
| DNS Lookup | Domain + record type | DNS answers | Strict resolver timeouts and response limits |
| WHOIS / RDAP | Domain or IP | Registration/registry data | Prefer RDAP; respect provider limits |
| TLS Certificate Inspector | Domain | Certificate chain metadata, expiry, SANs | Only connect to validated public hostnames |
| HTTP Header Inspector | URL | Response headers and selected security headers | GET/HEAD only; block private, loopback, link-local and metadata IPs |
| URL Reputation | URL/domain | Provider reputation | Do not fetch arbitrary URLs from the server |
| CVE Explorer | CVE ID / keyword / product | Vulnerability records | Use trusted feeds and show publication/update dates |

## OSINT tools (passive-first)
- Domain footprint: RDAP, DNS, certificate-transparency references.
- Email domain posture: MX, SPF, DMARC and DNS checks; no mailbox probing.
- Metadata inspector: local file parsing in browser; warn that metadata may contain personal information.
- IOC enrichment: hash/IP/domain lookups through configured reputation providers.
- Breach lookup: only through a legitimate provider; never request or store account passwords.

## Developer and learning tools
- Regex playground, JSON formatter, JWT inspector, encoding utilities.
- Linux permissions calculator.
- YARA rule editor / syntax helper (no execution of untrusted rules on the server in MVP).
- Log parser with local file processing and size limits.
- PCAP analysis is a later specialist module; browser upload limits and parser isolation required.
- Guided labs use synthetic data and intentionally vulnerable local examples only.

## Deferred / advanced
- Authenticated asset inventory for explicitly verified domains.
- Scheduled monitoring with user-defined scope and proof of control.
- PCAP parsing in isolated workers.
- YARA scanning in sandboxed jobs.
- Team workspaces and saved reports.

## Tool status labels
- Available: implemented and tested.
- Beta: implemented, with known limitations.
- API required: interface or specification exists; service not yet connected.
- Planned: not implemented.
Never display a tool as available merely because its card exists.
