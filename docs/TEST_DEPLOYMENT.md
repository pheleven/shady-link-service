# Test environment deployment

The test environment is isolated from production by Worker name, hostname, D1 database, KV namespace, rate-limit namespace, service binding, Turnstile widget, Access application, and secrets.

## Inventory

| Component | Test value |
|---|---|
| Redirect Worker | `shady-link-redirect-staging` |
| Creator Worker | `shady-link-creator-staging` |
| Reputation Worker | `shady-link-reputation-staging` |
| Redirect hostname | `test.shady.link` |
| Creator hostname | `make-test.shady.link` |
| D1 database | `shady-link-staging` |
| KV namespace | `shady-link-links-staging` |

Do not reuse a production D1 database, KV namespace, Turnstile widget, provider credential, Access audience, or rate-limit namespace. Keep `workers_dev` and preview URLs disabled.

The committed configuration caps staging Web Risk calls at 100 per UTC day and production at 2,800. These are enforced by an atomic D1 reservation before provider contact; do not raise them without reassessing the shared monthly allowance and deployment count.

## Account-side prerequisites

1. Create the test D1 database and KV namespace. Replace only the matching staging placeholders in `workers/creator/wrangler.staging.jsonc` and `workers/redirect/wrangler.staging.jsonc`.
2. Apply `infra/access` with an ignored tfvars file derived from `infra/access/staging.tfvars.example`. Copy its non-secret team-domain and audience outputs into the staging creator configuration.
3. Create a separate managed Turnstile widget restricted to `make-test.shady.link`. Copy its public site key into the staging creator configuration.
4. Create or select a test Google Web Risk credential restricted to the required API and project.
5. Configure secrets through Wrangler standard input or its interactive prompt. Never place values in a command argument, configuration file, Terraform state, repository file, log, or ticket.

Required creator secrets are `TURNSTILE_SECRET`, `ABUSE_HASH_SECRET`, and `ADMIN_API_TOKEN`. The reputation Worker requires `GOOGLE_WEB_RISK_API_KEY`.

## Release gate

Run from a clean checkout of the exact commit:

```bash
npm ci
npm run types:check
npm run test:all
npm run build
npm run dry-run:staging
npm audit --audit-level=low
terraform fmt -check -recursive infra/access
terraform -chdir=infra/access init -backend=false
terraform -chdir=infra/access validate
```

Review every Wrangler dry-run binding. It must reference only the three staging Workers, the staging D1/KV identifiers, staging URLs, and disabled bypasses.

## Deployment order

1. Deploy the reputation Worker so the staging service-binding target exists.
2. Store `GOOGLE_WEB_RISK_API_KEY` on that exact Worker and verify the binding name with `wrangler secret list`.
3. Apply all D1 migrations to `shady-link-staging` with the staging creator configuration.
4. Deploy the creator Worker, then store its three secrets and verify only their binding names.
5. Deploy the redirect Worker last.
6. Record the deployed version identifiers for rollback without recording secrets, destinations, capabilities, or personal data.

Do not deploy if any placeholder remains, any secret destination cannot be resolved unambiguously, or a dry run references a production Worker, hostname, D1 database, or KV namespace.

## Canary

Use only benign test destinations and provider-supplied reputation test URLs. Verify:

- 1-, 7-, and 30-day creation;
- invite-controlled 90- and 180-day creation;
- management read, extension, and revocation;
- terminal `410` behavior from more than one network after KV propagation;
- reputation provider failure fails creation closed;
- scheduled reconciliation and aggregate health;
- Access rejects missing/invalid identity and bearer combinations;
- Turnstile accepts a fresh correct-host/action token and rejects replay, wrong action, and wrong hostname.

Keep the creator restricted to approved testers until the canary is complete. The redirect hostname can remain public for realistic propagation tests because codes are random and test data must be non-sensitive.
