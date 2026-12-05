# Tool Specifications — Browser MVP

All MVP tools run in the browser. They must not transmit input to a remote service.

## Shared interaction contract
- Inputs are validated before execution.
- Invalid input produces a readable error; no raw stack traces.
- Results are rendered as text, never inserted as HTML.
- Copy action copies only the displayed result.
- Clear action removes entered input and the current result.
- Tool metadata must include category, purpose, execution mode, limitations and test coverage.
- Keep user input out of console logs and analytics.

## Hash Generator
- Input: UTF-8 text; algorithm SHA-256, SHA-384 or SHA-512.
- Output: lowercase hexadecimal digest.
- Implementation: SubtleCrypto.digest.
- Edge cases: empty string is a valid hash input; large text may require a future size cap.
- Tests: known vectors for empty string, ASCII and Unicode.

## Base64 Encoder / Decoder
- Input: UTF-8 text and operation.
- Output: standard Base64 or decoded UTF-8.
- Reject malformed Base64 and invalid UTF-8 on decode.
- Tests: ASCII, Arabic/Unicode, empty input, malformed padding and invalid byte sequences.

## URL Encoder / Decoder
- Input: URL component text and operation.
- Output: percent-encoded or decoded component.
- Invalid percent sequences must return a validation error.
- Tests: spaces, reserved characters, Unicode and malformed escapes.

## JWT Inspector
- Input: three-segment compact JWT.
- Output: decoded header and payload JSON, presence of signature segment, exp/iat display if valid.
- Must clearly state that signature verification is not performed.
- Reject malformed segment count, invalid Base64URL and invalid JSON.
- Tests: valid synthetic token, malformed segments, Unicode claims, absent optional claims and extreme timestamp values.

## Password Generator
- Input: length 8–128 and at least one character set.
- Output: generated password.
- Use crypto.getRandomValues with rejection sampling for unbiased index selection.
- Ensure at least one character from each selected set; shuffle with cryptographically secure random indices.
- Tests: min/max length, set constraints, no-set validation, statistical smoke test (not a cryptographic proof).

## IPv4 Subnet Calculator
- Input: IPv4 address plus CIDR prefix 0–32.
- Output: normalized IP, network, mask, broadcast, total addresses and usable host range.
- Explicitly document /31 and /32 behavior.
- Tests: /0, /8, /24, /31, /32, invalid octets, missing prefix and prefix >32.

## JSON Formatter
- Input: JSON text.
- Output: pretty JSON and top-level type.
- Parse errors must be shown safely; do not evaluate JSON as JavaScript.
- Tests: object, array, string, number, null, malformed JSON and nested data.

## Regex Tester
- Input: JavaScript pattern, flags and sample text.
- Output: match values, offsets and capture groups.
- Validate duplicate/unsupported flags; cap input and pattern size.
- Warn about catastrophic backtracking. A future worker with execution timeout should be considered before exposing arbitrary patterns to a public service.
- Tests: simple match, capture groups, global matching, zero-length matches, invalid syntax and duplicate flags.

## OSINT Domain Footprint\n- Input: a public domain name, not a URL or IP address.\n- Data sources: rdap.org and Google Public DNS over HTTPS.\n- Records: A, AAAA, MX, TXT, NS, CAA and _dmarc TXT.\n- Request behavior: parallel passive lookups with a 10-second per-request timeout.\n- Output: registration events/status/nameservers, DNS answers, basic SPF/DMARC marker detection and provider errors.\n- Privacy: the domain is sent to the named third-party providers; no results are retained unless explicitly copied by the user.\n- Limitations: no certificate transparency, subdomain enumeration, ASN enrichment, port scanning or exploit testing. SPF/DMARC markers are not full policy validation.\n\n## Future remote tool contract
Remote tools must declare: provider, data transmitted, purpose, authorization requirements, timeout, payload cap, rate limit, retention, output provenance and limitations. Never create an anonymous open proxy or arbitrary server-side URL fetch endpoint.
