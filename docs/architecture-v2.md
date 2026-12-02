# VAULTLY — Target Architecture

## Architecture overview
A modular monolith first; split services only when operational evidence justifies it.

### Frontend
- React + TypeScript + Vite for the long-term application.
- Tailwind CSS and accessible component primitives.
- Tool registry drives navigation, search, categories, status and input schemas.
- Local-only tools execute in the browser and do not call the API.
- Web Workers for expensive local parsing/hashing to keep the UI responsive.
- Shared result panel: validation, output, copy/export, execution time and caveats.

### Backend
- Python + FastAPI.
- Versioned REST API under /api/v1.
- Tool adapters grouped by domain: network, web, OSINT, threat-intel.
- Pydantic request/response schemas; typed errors and request IDs.
- PostgreSQL only for accounts, preferences, saved reports and audit metadata when required.
- Redis may be introduced for rate limiting and background jobs; not required for browser-local MVP.
- Background worker queue for bounded asynchronous jobs in a later phase.

### Initial repository transition
The existing root index.html/style.css/app.js is the current static prototype. Replace its product experience with the Vaultly toolkit shell while keeping the first release deployable as a static GitHub Pages site. The existing password-manager API and data model are legacy scaffolding; do not expose them as part of the new product. Preserve them until the new platform is stable, then archive or remove them in a separately reviewed change.

## Logical modules
- app-shell: routing, layout, responsive navigation, search.
- tool-registry: metadata, category, status, execution mode and schema.
- tools-local: browser-only utilities.
- api-client: typed API calls, timeout and error normalization.
- api-tools: server-backed lookups.
- policy: target validation, provider quotas and safe execution rules.
- observability: structured logs, metrics and request IDs (no sensitive input logging).

## Execution model
1. Local tool: validate in browser -> execute locally -> render result. No network request.
2. Passive lookup: user submits a narrow query -> API validates syntax and scope -> provider adapter performs a bounded lookup -> normalized result with provider and timestamp.
3. Active assessment (future): require authenticated user, proof of asset control, explicit target scope, job limits and audit record before execution. Never expose arbitrary scanning as an anonymous endpoint.

## Data model (only when persistence is needed)
- users: account identity and authentication metadata.
- user_preferences: theme and UI preferences.
- saved_reports: owner, tool_id, created_at, sanitized input summary, result JSON, expiry.
- audit_events: actor, action, scope, timestamp, outcome; exclude secrets and raw payloads.
- api_usage: user, provider, quota window, count.

Avoid storing raw sensitive inputs by default. Define retention and deletion policies before adding persistence.

## API conventions
- JSON over HTTPS.
- /api/v1/tools/{tool}/... endpoints grouped by capability.
- Request IDs, strict schemas, bounded payload sizes, explicit timeouts.
- Rate limit by account and IP; provider quotas enforced server-side.
- Do not expose provider API keys to the browser.
- No open proxy, URL fetch endpoint, DNS rebinding bypass or arbitrary file retrieval.

## Deployment
- Static frontend: GitHub Pages for MVP, later CDN/static hosting.
- API: containerized FastAPI on a managed host.
- Secrets: host secret manager/environment, never committed.
- Database: managed PostgreSQL only when persistence is introduced.
- Separate development/staging/production configuration.
- CI: lint, typecheck, unit tests, dependency audit and build.
