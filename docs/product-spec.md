# VAULTLY — Product Specification

## Product vision
Vaultly is a modular, browser-first cybersecurity toolkit for learners and practitioners. It combines safe, understandable utilities with progressively advanced analysis workflows. It is not a vulnerability scanner or an offensive automation platform by default.

## Audiences
- Learners: guided explanations, examples, input validation and clear output.
- Practitioners: fast utilities, copy/export actions, reproducible results and transparent limitations.

## Product principles
1. Useful tools before decorative dashboards.
2. Explain what a result means and what it does not mean.
3. Prefer local browser execution for data that does not need a server.
4. Never upload user input unless a tool explicitly requires a remote lookup and the user initiates it.
5. Safe defaults: passive lookups, explicit scope, rate limits and no arbitrary target scanning.
6. Every tool has a specification, tests, limitations and a security review.

## Information architecture
- Overview
- All Tools
- Network
- Web Security
- OSINT
- Cryptography
- Developer
- Learning Lab
- Settings / Privacy

## MVP experience
The first release is a static, responsive web app with browser-local utilities:
- Hash Generator (SHA-256 / SHA-384 / SHA-512 using Web Crypto)
- Base64 Encoder / Decoder (UTF-8 safe)
- URL Encoder / Decoder
- JWT Inspector (decode only; never claim signature verification)
- Password Generator (Web Crypto randomness)
- IPv4 Subnet Calculator
- JSON Formatter / Validator
- Regex Tester

Tools requiring external network access are clearly marked as server/API-dependent until the backend and safe execution controls exist.

## Non-goals for MVP
- No arbitrary port scanning, exploit execution, brute force, credential stuffing or stealth features.
- No automatic crawling of user-supplied targets.
- No claims that passive checks prove a system is secure.
- No account system unless saved workspaces or user preferences genuinely require one.

## Success criteria
- Core local tools work without an account.
- Keyboard accessible and usable on mobile.
- Each result includes copy/reset controls and relevant caveats.
- No user-provided content is sent to a server by local-only tools.
- Unit tests cover parsing, validation, boundary cases and error handling.


## Core modules now present
- Password Manager: browser-local encrypted vault using AES-256-GCM and PBKDF2-HMAC-SHA-256 (600,000 iterations), with credential CRUD, search and inactivity lock. No recovery key or synchronization; experimental only.
- OSINT Domain Footprint: passive RDAP registration lookup and DNS A/AAAA/MX/TXT/DMARC TXT queries through public providers. The user is told which providers receive the target domain.
