import QRCode from "qrcode";

interface CreateResponse { shortUrl?: string; expiresAt?: string; managementUrl?: string; error?: string }
interface LinkDetails {
  code: string;
  shortUrl: string;
  destination: string;
  createdAt: string;
  expiresAt: string;
  status: string;
  lifetimeDays: number;
  maxLifetimeDays: number;
  accessClass: "public" | "invite";
  reputation: { status: string; checkedAt: string | null };
}
interface TurnstileRenderOptions {
  sitekey: string;
  theme: "dark";
  action: "create_link";
  callback(token: string): void;
  "error-callback"(code: string): void;
  "expired-callback"(): void;
  "timeout-callback"(): void;
  "response-field": false;
}
interface TurnstileApi {
  render(container: HTMLElement, options: TurnstileRenderOptions): string;
  reset(widgetId: string): void;
}

declare global { interface Window { turnstile?: TurnstileApi } }

const createPanel = document.querySelector<HTMLElement>("#creator-panel")!;
const managePanel = document.querySelector<HTMLElement>("#manage-panel")!;
const form = document.querySelector<HTMLFormElement>("#create-form")!;
const createStatus = document.querySelector<HTMLElement>("#create-status")!;
const inviteRow = document.querySelector<HTMLElement>("#invite-row")!;
const createSubmit = form.querySelector<HTMLButtonElement>('button[type="submit"]')!;
let currentShortUrl = "";
let currentExpiresAt = "";
let currentSvg = "";
let turnstileRequired = true;
let turnstileToken = "";
let turnstileWidgetId: string | null = null;

document.querySelectorAll<HTMLInputElement>('input[name="lifetime"]').forEach((input) => input.addEventListener("change", () => {
  inviteRow.hidden = Number(input.value) < 90 || !input.checked;
}));

const managementRoute = location.pathname.match(/^\/manage\/([0-9A-Za-z]{8})$/);
if (managementRoute) {
  const token = new URLSearchParams(location.hash.slice(1)).get("token");
  history.replaceState(null, "", `${location.pathname}${location.search}`);
  createPanel.hidden = true;
  managePanel.hidden = false;
  if (token) void loadManagement(managementRoute[1]!, token);
  else setStatus(document.querySelector<HTMLElement>("#manage-status")!, "The private management capability is missing. Use the complete link you saved when the short link was created.", true);
} else {
  void configureTurnstile();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (turnstileRequired && !turnstileToken) {
    createSubmit.disabled = true;
    setStatus(createStatus, "Complete human verification before creating the link.", true);
    return;
  }
  createSubmit.disabled = true;
  setStatus(createStatus, "Checking destination reputation…");
  try {
    const data = new FormData(form);
    const { response, body } = await requestJson<CreateResponse>("/api/links", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        destination: data.get("destination"),
        lifetimeDays: Number(data.get("lifetime")),
        inviteCode: data.get("invite") || undefined,
        turnstileToken: turnstileRequired ? turnstileToken : "local-dev",
      }),
    });
    if (!response.ok || !body.managementUrl) {
      setStatus(createStatus, body.error ?? "Link creation failed.", true);
      return;
    }
    location.assign(body.managementUrl);
  } catch {
    setStatus(createStatus, "The service could not complete the request. No result was accepted by this page.", true);
  } finally {
    if (turnstileRequired) resetTurnstile();
    else createSubmit.disabled = false;
  }
});

async function configureTurnstile(): Promise<void> {
  try {
    const { response, body } = await requestJson<{ turnstileSiteKey?: string | null; localBypass?: boolean }>("/api/config");
    if (!response.ok) throw new Error("config_failed");
    if (body.localBypass) {
      turnstileRequired = false;
      createSubmit.disabled = false;
      return;
    }
    if (!body.turnstileSiteKey) throw new Error("sitekey_missing");
    const widget = document.querySelector<HTMLElement>("#turnstile-widget")!;
    const turnstile = await loadTurnstile();
    turnstileWidgetId = turnstile.render(widget, {
      sitekey: body.turnstileSiteKey,
      theme: "dark",
      action: "create_link",
      "response-field": false,
      callback: (token) => {
        turnstileToken = token;
        createSubmit.disabled = false;
      },
      "error-callback": () => {
        turnstileToken = "";
        createSubmit.disabled = true;
        setStatus(createStatus, "Human verification could not be completed. Retry the verification or reload the page.", true);
      },
      "expired-callback": resetTurnstile,
      "timeout-callback": resetTurnstile,
    });
  } catch {
    setStatus(createStatus, "Human verification could not be initialized. Try again later.", true);
    createSubmit.disabled = true;
  }
}

async function loadTurnstile(): Promise<TurnstileApi> {
  if (isTurnstileReady(window.turnstile)) return window.turnstile;
  const script = document.createElement("script");
  script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
  script.async = true;
  const loaded = new Promise<void>((resolve, reject) => {
    const timeout = window.setTimeout(() => reject(new Error("turnstile_load_timeout")), 15_000);
    script.addEventListener("load", () => {
      window.clearTimeout(timeout);
      resolve();
    }, { once: true });
    script.addEventListener("error", () => {
      window.clearTimeout(timeout);
      reject(new Error("turnstile_load_failed"));
    }, { once: true });
  });
  document.head.append(script);
  await loaded;
  if (!isTurnstileReady(window.turnstile)) throw new Error("turnstile_api_missing");
  return window.turnstile;
}

function isTurnstileReady(value: unknown): value is TurnstileApi {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<TurnstileApi>;
  return typeof candidate.render === "function" && typeof candidate.reset === "function";
}

function resetTurnstile(): void {
  turnstileToken = "";
  createSubmit.disabled = true;
  if (turnstileWidgetId && window.turnstile) window.turnstile.reset(turnstileWidgetId);
}

async function loadManagement(code: string, token: string): Promise<void> {
  const manageStatus = document.querySelector<HTMLElement>("#manage-status")!;
  const privateUrl = `${location.origin}/manage/${code}#token=${encodeURIComponent(token)}`;
  const management = document.querySelector<HTMLElement>("#management-url")!;
  management.textContent = privateUrl;
  document.querySelector("#copy-management")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(privateUrl);
      setStatus(manageStatus, "Management link copied.");
    } catch {
      setStatus(manageStatus, "Copy was blocked by the browser. Select and copy the displayed link manually.", true);
    }
  });

  const load = async (): Promise<LinkDetails | null> => {
    try {
      const { response, body } = await requestJson<LinkDetails & { error?: string }>(`/api/links/${code}`, { headers: { authorization: `Bearer ${token}` } });
      if (!response.ok || !body.code || !body.shortUrl || !validShortUrl(body.shortUrl, body.code) || !body.destination || !body.createdAt || !body.expiresAt || !body.reputation) {
        setStatus(manageStatus, body.error ?? "Unable to load link.", true);
        return null;
      }
      const details = body as LinkDetails;
      setStatus(manageStatus, "Management capability accepted.");
      currentShortUrl = details.shortUrl;
      document.querySelector<HTMLElement>("#link-details")!.innerHTML = `<dt>Short link</dt><dd>${escapeHtml(currentShortUrl)}</dd><dt>Destination</dt><dd>${escapeHtml(details.destination)}</dd><dt>Created</dt><dd>${escapeHtml(formatDate(details.createdAt))}</dd><dt>Expires</dt><dd>${escapeHtml(formatDate(details.expiresAt))}</dd><dt>Status</dt><dd>${escapeHtml(details.status)}</dd><dt>Last check</dt><dd>${escapeHtml(details.reputation.checkedAt ? formatDate(details.reputation.checkedAt) : "Pending")}</dd>`;
      currentExpiresAt = details.expiresAt;
      currentSvg = await QRCode.toString(currentShortUrl, { type: "svg", errorCorrectionLevel: "M", margin: 4, color: { dark: "#0e1110", light: "#e8e2d6" } });
      const short = document.querySelector<HTMLAnchorElement>("#short-url")!;
      short.textContent = currentShortUrl;
      short.href = currentShortUrl;
      document.querySelector<HTMLElement>("#qr-preview")!.innerHTML = currentSvg;
      setStatus(document.querySelector<HTMLElement>("#extension-authorization")!, `Authorized maximum: ${details.maxLifetimeDays} days from original creation.`);
      document.querySelectorAll<HTMLOptionElement>("#extend-days option").forEach((option) => {
        const candidateExpiry = new Date(details.createdAt).getTime() + Number(option.value) * 86_400_000;
        option.disabled = details.status !== "active" || Number(option.value) > details.maxLifetimeDays || candidateExpiry <= new Date(details.expiresAt).getTime();
        option.hidden = option.disabled;
      });
      const firstEnabled = document.querySelector<HTMLOptionElement>("#extend-days option:not(:disabled)");
      if (firstEnabled) firstEnabled.selected = true;
      const extendSelect = document.querySelector<HTMLSelectElement>("#extend-days")!;
      const extendButton = document.querySelector<HTMLButtonElement>("#extend")!;
      extendSelect.hidden = !firstEnabled;
      extendButton.hidden = !firstEnabled;
      extendButton.disabled = !firstEnabled;
      const deleteButton = document.querySelector<HTMLButtonElement>("#delete")!;
      const terminal = details.status === "revoked" || details.status === "expired";
      deleteButton.disabled = terminal;
      deleteButton.textContent = terminal ? "Link deleted" : "Delete link";
      const extensionMessage = details.status !== "active"
        ? `This link is ${details.status.replace("_", " ")} and cannot be extended.`
        : firstEnabled ? "" : `Maximum authorized lifetime reached. This link cannot extend beyond ${details.maxLifetimeDays} days from its original creation time.`;
      setStatus(document.querySelector<HTMLElement>("#extension-status")!, extensionMessage);
      return details;
    } catch {
      setStatus(manageStatus, "The service could not load this link.", true);
      return null;
    }
  };

  await load();
  document.querySelector("#extend")?.addEventListener("click", async () => {
    setStatus(manageStatus, "Rechecking destination…");
    const lifetimeDays = Number(document.querySelector<HTMLSelectElement>("#extend-days")!.value);
    try {
      const { response, body } = await requestJson<{ error?: string }>(`/api/links/${code}`, { method: "PATCH", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify({ lifetimeDays }) });
      if (!response.ok) setStatus(manageStatus, body.error ?? "Extension failed.", true);
      else await load();
    } catch {
      setStatus(manageStatus, "Extension failed because the service did not return a valid response.", true);
    }
  });
  document.querySelector("#delete")?.addEventListener("click", async () => {
    if (!confirm("Revoke this link? This cannot be undone.")) return;
    try {
      const nearbyStatus = document.querySelector<HTMLElement>("#extension-status")!;
      const { response, body } = await requestJson<{ revoked?: boolean; notice?: string; error?: string }>(`/api/links/${code}`, { method: "DELETE", headers: { authorization: `Bearer ${token}` } });
      if (!response.ok || !body.revoked) {
        setStatus(nearbyStatus, body.error ?? "Deletion failed.", true);
        return;
      }
      await load();
      setStatus(nearbyStatus, body.notice ?? "Link deleted. The redirect is disabled.");
    } catch {
      setStatus(document.querySelector<HTMLElement>("#extension-status")!, "Deletion status could not be confirmed. Reload the private management link before relying on it.", true);
    }
  });
}

document.querySelector("#download-svg")?.addEventListener("click", () => download(new Blob([currentSvg], { type: "image/svg+xml" }), fileName("svg")));
document.querySelector("#download-png")?.addEventListener("click", async () => {
  const dataUrl = await QRCode.toDataURL(currentShortUrl, { width: 1200, errorCorrectionLevel: "M", margin: 4, color: { dark: "#0e1110", light: "#e8e2d6" } });
  download(await (await fetch(dataUrl)).blob(), fileName("png"));
});

async function requestJson<T>(input: RequestInfo | URL, init?: RequestInit): Promise<{ response: Response; body: Partial<T> & { error?: string } }> {
  const response = await fetch(input, init);
  const text = await response.text();
  let body: unknown;
  try { body = JSON.parse(text); } catch { throw new Error("invalid_json_response"); }
  if (body === null || typeof body !== "object" || Array.isArray(body)) throw new Error("invalid_json_response");
  return { response, body: body as Partial<T> & { error?: string } };
}

function setStatus(element: HTMLElement, message: string, error = false): void { element.textContent = message; element.classList.toggle("error", error); }
function validShortUrl(value: string, code: string): boolean {
  try {
    const url = new URL(value);
    return (url.protocol === "https:" || (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))) && !url.username && !url.password && !url.search && !url.hash && url.pathname === `/${code}`;
  } catch { return false; }
}
function formatDate(value: string): string { return new Date(value).toLocaleString(undefined, { dateStyle: "long", timeStyle: "short" }); }
function fileName(extension: string): string { const date = currentExpiresAt.slice(0, 10); const code = currentShortUrl.split("/").pop(); return `shady-link-${code}-expires-${date}.${extension}`; }
function download(blob: Blob, name: string): void { const link = document.createElement("a"); link.href = URL.createObjectURL(blob); link.download = name; link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 1000); }
function escapeHtml(value: string): string { return value.replace(/[&<>'"]/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" })[character]!); }
