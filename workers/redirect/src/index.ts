import { CODE_PATTERN, SECURITY_HEADERS, terminalDenyKey, type RedirectRecord } from "@shady/shared";
import type { RedirectBindings } from "./bindings.generated";

export type RedirectEnv = RedirectBindings;

export async function handleRedirect(request: Request, env: RedirectEnv, now = new Date()): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") return new Response("Method not allowed", { status: 405, headers: { ...SECURITY_HEADERS, allow: "GET, HEAD" } });
  const url = new URL(request.url);
  if (url.pathname === "/") return new Response(null, { status: 302, headers: { ...SECURITY_HEADERS, location: env.PERSONAL_SITE_URL ?? "https://www.shady.link/" } });
  const code = url.pathname.slice(1);
  if (!CODE_PATTERN.test(code) || url.pathname.includes("/", 1)) return textPage(404, "Link not found", "This short link does not exist.");

  const terminalDeny = await env.LINKS.get(terminalDenyKey(code));
  if (terminalDeny !== null) return textPage(410, "Link expired", "This short link has expired or was revoked.");

  const record = await env.LINKS.get<RedirectRecord>(`link:${code}`, "json");
  if (!record) return textPage(404, "Link not found", "This short link does not exist or is no longer retained.");
  if (record.status === "blocked_reputation") return warningPage(record.threatTypes ?? []);
  if (record.status === "revoked" || new Date(record.expiresAt) <= now) return textPage(410, "Link expired", "This short link has expired or was revoked.");

  return new Response(null, { status: 302, headers: { ...SECURITY_HEADERS, location: record.destination } });
}

function textPage(status: number, title: string, message: string): Response {
  return html(status, `<main><p class="eyebrow">shady.link</p><h1>${title}</h1><p>${message}</p><a href="https://www.shady.link/">Visit the main site</a></main>`);
}

function warningPage(threatTypes: string[]): Response {
  const category = threatTypes.includes("SOCIAL_ENGINEERING") ? "a deceptive site" : threatTypes.includes("MALWARE") ? "malware" : "potentially harmful content";
  return html(451, `<main><p class="eyebrow">shady.link · redirect disabled</p><h1>Potentially harmful destination</h1><p>This link has been disabled because its destination matched a reputation list for ${category}. Reputation services can produce false positives and false negatives.</p><p class="advisory">Advisory provided by <a href="https://cloud.google.com/web-risk/docs/advisory">Google</a>.</p></main>`);
}

function html(status: number, body: string): Response {
  const document = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>shady.link</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0e1110;color:#e8e2d6;font:20px/1.5 Georgia,serif}main{width:min(650px,calc(100% - 3rem));border-top:3px solid #a96752;padding-top:2rem}h1{font-size:clamp(2.8rem,8vw,5.5rem);line-height:.92;margin:.4rem 0 1.5rem}p{color:#98a099}.eyebrow,.advisory,a{font:14px/1.5 ui-monospace,monospace}.eyebrow{color:#aa97b2;text-transform:uppercase}a{color:#e8e2d6}</style>${body}</html>`;
  return new Response(document, { status, headers: { ...SECURITY_HEADERS, "content-type": "text/html; charset=utf-8" } });
}

export default { fetch: (request, env) => handleRedirect(request, env) } satisfies ExportedHandler<RedirectEnv>;
