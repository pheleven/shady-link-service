import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");

function config(worker, environment) {
  const file = environment === "production" ? "wrangler.jsonc" : "wrangler.staging.jsonc";
  return JSON.parse(readFileSync(resolve(root, `workers/${worker}/${file}`), "utf8"));
}

function requireCondition(condition, message) {
  if (!condition) throw new Error(message);
}

const creator = config("creator", "staging");
const creatorProduction = config("creator", "production");
const redirect = config("redirect", "staging");
const redirectProduction = config("redirect", "production");
const reputation = config("reputation", "staging");
const reputationProduction = config("reputation", "production");

requireCondition(creator.name === "shady-link-creator-staging", "Creator staging Worker name drifted.");
requireCondition(redirect.name === "shady-link-redirect-staging", "Redirect staging Worker name drifted.");
requireCondition(reputation.name === "shady-link-reputation-staging", "Reputation staging Worker name drifted.");
requireCondition(creator.routes?.[0]?.pattern === "make-test.shady.link", "Creator staging route must remain isolated.");
requireCondition(redirect.routes?.[0]?.pattern === "test.shady.link", "Redirect staging route must remain isolated.");
requireCondition(creator.d1_databases?.[0]?.database_name === "shady-link-staging", "Creator must use the staging D1 database.");
requireCondition(creator.kv_namespaces?.[0]?.id === redirect.kv_namespaces?.[0]?.id, "Creator and redirect must share the staging KV namespace.");
requireCondition(creator.services?.[0]?.service === reputation.name, "Creator must bind the staging reputation Worker.");

for (const worker of [creator, redirect, reputation]) {
  requireCondition(worker.workers_dev === false && worker.preview_urls === false, `${worker.name} must disable workers.dev and preview URLs.`);
}

requireCondition(creator.vars?.ENVIRONMENT === "staging", "Creator environment must be staging.");
for (const bypass of ["LOCAL_TURNSTILE_BYPASS", "LOCAL_ACCESS_BYPASS", "LOCAL_REPUTATION_BYPASS"]) {
  requireCondition(creator.vars?.[bypass] === "false", `${bypass} must remain disabled in staging.`);
}
requireCondition(creator.vars?.SHORT_BASE_URL === "https://test.shady.link", "Staging short URL drifted.");
requireCondition(creator.vars?.CREATOR_BASE_URL === "https://make-test.shady.link", "Staging creator URL drifted.");
requireCondition(creator.vars?.TURNSTILE_EXPECTED_HOSTNAME === "make-test.shady.link", "Staging Turnstile hostname drifted.");
requireCondition(creator.vars?.WEB_RISK_DAILY_LIMIT === "100", "Staging Web Risk daily limit must remain 100.");
requireCondition(creatorProduction.vars?.WEB_RISK_DAILY_LIMIT === "2800", "Production Web Risk daily limit must remain 2800.");
requireCondition(creator.observability?.enabled === false && creatorProduction.observability?.enabled === false, "Creator persistent observability must remain disabled.");
requireCondition(
  redirect.observability?.enabled === false && redirectProduction.observability?.enabled === false
    && reputation.observability?.enabled === false && reputationProduction.observability?.enabled === false,
  "Data-plane observability must remain disabled.",
);

const productionRateIds = new Set(creatorProduction.ratelimits.map(({ namespace_id }) => namespace_id));
for (const { namespace_id } of creator.ratelimits) {
  requireCondition(!productionRateIds.has(namespace_id), `Staging rate-limit namespace ${namespace_id} overlaps production.`);
}
