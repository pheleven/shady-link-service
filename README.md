# shady.link service

Independent Cloudflare service for expiring short links and browser-generated QR codes. This project has no runtime, storage, service-binding, or deployment dependency on the personal site.

## Components

- `workers/redirect`: public `shady.link/{code}` redirect edge. It has only the redirect KV binding and accepts only `GET` and `HEAD`.
- `workers/creator`: `make.shady.link` UI and API. It owns D1 management state, KV writes, invitations, management capabilities, reports, and scheduled reputation rechecks.
- `workers/reputation`: internal-only RPC service holding the Google Web Risk credential. It has no public route and no storage binding.
- `apps/creator`: static creator/management UI. QR SVG and PNG outputs are generated entirely in the browser.

## Implemented policy

- Public lifetimes: 1, 7, and 30 days; default 30 days.
- Invite-only lifetimes: 90 and 180 days.
- Eight-character random base62 codes; no custom aliases or destination mutation.
- Creation fails closed when Google Web Risk is unavailable or reports a match.
- Web Risk calls require an atomic D1 allowance reservation before provider contact. Production is capped at 2,800 calls per UTC day and staging at 100; exhaustion fails closed.
- Periodic reputation checks: 72 hours for 7/30-day links and 24 hours for 90/180-day links.
- A failed periodic check marks reputation data stale and retries in one hour; it does not disable an already-active link.
- Reputation-blocked links return a qualified warning with required Google attribution.
- Management tokens are returned once in a URL fragment and stored only as SHA-256 hashes.
- Management routes clear the fragment before API use and load no third-party executable content. Creation moves to that first-party-only route before displaying the capability.
- Redirect records remain as tombstones for 30 days after logical expiration, allowing `410 Gone` responses.
- No application click tracking, per-click redirect records, destination fetching, previewing, or screenshots. The application does not write raw IP addresses to D1, KV, or custom logs; Cloudflare processes client IPs for delivery, rate limiting, Turnstile, aggregate metrics, and other platform functions.
- Destination address literals must be global unicast. Hostnames are not resolved or fetched by the service.
- Reports require a retained link, are deduplicated per daily reporter fingerprint and code, and have a 1,000-report UTC daily service ceiling.
- Public management requests are throttled before capability hashing or D1 access using per-client and coarse service rate-limit bindings.

## Consistency decision

KV remains the redirect read plane for V1. D1 is the desired-state authority. Every activation, extension, revocation, expiration, reputation block, and restoration conditionally advances a monotonic state version and transactionally writes the exact desired redirect record to an outbox. The creator checks D1 authority before and after KV writes, reapplies newer authority when writers race, retries incomplete transitions every minute with bounded backoff, and exposes aggregate administrative health. Activation failures write a deny state and retain reconciliation state until the stores agree.

Revocation and expiration also write a separate terminal-deny KV tombstone before updating the mutable redirect record. Active and reputation-state writers never remove that tombstone, and the redirect Worker checks it first. This prevents an older active writer from re-enabling a terminal link even if its post-write D1 check fails. It adds one KV read to each short-link request and retains the tombstone for the same 30-day post-termination window as the redirect record.

This does not make KV strongly consistent. Creation and later state changes can take 60 seconds or more to become visible in every region. The creator UI discloses that delay. If prompt global revocation becomes a hard requirement, replace the KV read plane with a strongly consistent design rather than weakening the disclosure.

Extensions set an absolute lifetime from the original creation timestamp. They must increase the current expiration and cannot exceed the lifetime authorized when the link was created.

## Data retention and logging

- Abuse fingerprints and Web Risk allowance aggregates: current and preceding UTC date. Fingerprints are daily HMACs; allowance records contain only UTC date and aggregate count.
- Reputation events, including short code, destination hash, result, threat types, and timestamp, and categorized service errors: scheduled for deletion after seven days.
- Abuse reports and pseudonymous administrative actor/operation audit records: scheduled for deletion after 30 days.
- Link data: while active, then scheduled for deletion 30 days after expiration or revocation. Hourly cleanup can add about one hour, and unresolved redirect reconciliation can delay deletion.
- Persistent observability is disabled for all service Workers. Temporary live-log sessions can expose request URLs while an operator is actively connected; Cloudflare states that live logging does not store those events. Aggregate Cloudflare platform metrics remain available.
- D1 Time Travel is always enabled by Cloudflare and can preserve recoverable history after application deletion for seven days on Workers Free or 30 days on Workers Paid.
- Cloudflare currently injects Network Error Logging headers for the zone. Supporting browsers can report failed-request URLs and network conditions to Cloudflare; Cloudflare states that the NEL pipeline does not log client IP addresses or share reports with third parties.
- The Google Web Risk Lookup API receives each complete submitted destination URL.

The public creator page contains the same operational disclosure. Local procedures are kept in ignored `.local/` files.

## Deferred monetization seam

V1 has no checkout, account, or payment-provider dependency. The link schema reserves `billing_class`, `account_id`, and `payment_reference` so a durable, account-backed tier can be added without coupling payment processing to the redirect Worker. If operating cost justifies it, the intended first paid option is an annual durable-link tier; public expiring links remain the acquisition surface. Set cost and abuse thresholds before enabling it, and keep billing failure handling outside the redirect request path.

## Local checks

```bash
npm install
npm run build
npm test
npm run types:check
npm audit --audit-level=low
```

Each local bypass is deliberately double-gated. It operates only when both `ENVIRONMENT=local` and the corresponding `LOCAL_*_BYPASS=true` value are present. Production configuration sets `ENVIRONMENT=production` and all bypass flags to `false`.

Copy `workers/creator/.dev.vars.example` to a local `.dev.vars` file before local creator development. Never commit `.dev.vars`.

Initialize local D1 state:

```bash
npx wrangler d1 migrations apply shady-link --local -c workers/creator/wrangler.jsonc
```

Build and run the creator on `http://localhost:8788`:

```bash
npm run dev:creator
```

Run the redirect Worker separately on `http://localhost:8787`:

```bash
npm run dev:redirect
```

Local multi-Worker KV state and service bindings should be exercised with Wrangler's persisted local state before deployment. The automated suite tests policy, strict schemas, redirect behavior, reputation adapters, real local D1/KV reconciliation and retention, fault injection, management-capability browser behavior, warnings, and local-bypass containment without calling production services.

Test-environment preparation and deployment gates are documented in [`docs/TEST_DEPLOYMENT.md`](docs/TEST_DEPLOYMENT.md). The committed staging configurations contain placeholders only and cannot target production resources or hostnames.

## License

This project is open source under the [MIT License](LICENSE).

## Cloud resources required

Create, but do not share with the personal-site project:

1. One D1 database named `shady-link`.
2. One KV namespace used by creator and redirect Workers.
3. One Turnstile widget restricted to `make.shady.link`.
4. One Google Cloud project with Web Risk Lookup enabled.
5. Three resource-scoped Cloudflare deployment tokens, one for each Worker.
6. A Cloudflare Access application and named-administrator policy for `/api/admin/*`, represented in `infra/access`.

Replace the placeholder D1, KV, Turnstile, and Access values in the Wrangler configurations. `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` are non-secret outputs from the Access deployment. Add secrets using Wrangler; never place them in Wrangler JSON:

```bash
npx wrangler secret put GOOGLE_WEB_RISK_API_KEY -c workers/reputation/wrangler.jsonc
npx wrangler secret put TURNSTILE_SECRET -c workers/creator/wrangler.jsonc
npx wrangler secret put ABUSE_HASH_SECRET -c workers/creator/wrangler.jsonc
npx wrangler secret put ADMIN_API_TOKEN -c workers/creator/wrangler.jsonc
```

Apply production migrations before deploying creator:

```bash
npx wrangler d1 migrations apply shady-link --remote -c workers/creator/wrangler.jsonc
```

Deploy order: reputation, creator, redirect. Keep `workers_dev=false` and `preview_urls=false` for every production Worker. The reputation Worker must remain reachable only through its service binding. Binding-only TypeScript interfaces are generated from Wrangler configuration; run `npm run types:generate` after intentional binding changes and require `npm run types:check` in CI.

## Administrative API

Administrative calls require both a valid Cloudflare Access application JWT in `Cf-Access-Jwt-Assertion` and `Authorization: Bearer $ADMIN_API_TOKEN`. The Worker validates RS256 signature, issuer, audience, expiration, and subject. Authorized calls are recorded using a pseudonymous actor hash and operation only.

The Access application and policy are defined under `infra/access` with exact administrator emails and IdP IDs supplied through an ignored `.tfvars` file. After applying it, set the creator's `ACCESS_AUD` and `ACCESS_TEAM_DOMAIN` from the Terraform outputs. The administrative bearer remains a separate second factor.

Create an invite, shown once:

```bash
SHADY_ACCESS_TOKEN="$(cloudflared access token -app=https://make.shady.link/api/admin/)"
curl -X POST https://make.shady.link/api/admin/invites \
  -H "cf-access-token: $SHADY_ACCESS_TOKEN" \
  -H "Authorization: Bearer $ADMIN_API_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"label":"conference","expiresAt":"2026-12-31T00:00:00Z","uses":20,"allow90":true,"allow180":true}'
```

Other operations:

- `GET /api/admin/reports?limit=50&cursor={last_id}`
- `PATCH /api/admin/reports/{id}` with `{"status":"reviewing"}` or `{"status":"closed"}`
- `POST /api/admin/links/{code}/revoke`
- `POST /api/admin/reputation/run`
- `GET /api/admin/reputation/status`
- `GET /api/admin/sync/status`

## Operational cautions

- Google Web Risk Lookup receives the complete destination URL. The creator UI discloses this before submission.
- A `no_match` response means only that no known threat matched at check time. It is never presented as a safety guarantee.
- Do not automatically submit destinations to active scanners. This implementation does not fetch destination content or follow redirect chains.
- Rate limiting is intentionally not used for exact invitation accounting; D1 conditionally decrements invite use.
- Confirm the account's plan-level Workers CPU enforcement, configure available billing notifications, and rehearse D1 Time Travel rollback against a non-production database before launch.
