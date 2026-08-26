import { expect, test } from "@playwright/test";

const code = "aB123456";
const token = "private-management-capability";
const details = {
  code,
  shortUrl: `https://test.shady.link/${code}`,
  destination: "https://example.com/path",
  createdAt: "2026-08-23T00:00:00.000Z",
  expiresAt: "2026-09-22T00:00:00.000Z",
  status: "active",
  lifetimeDays: 30,
  maxLifetimeDays: 30,
  accessClass: "public",
  reputation: { status: "no_match", checkedAt: "2026-08-23T00:00:00.000Z" },
};

test("management clears the fragment before API use and makes no third-party requests", async ({ page }) => {
  const requests: string[] = [];
  let urlAtApiRequest = "";
  page.on("request", (request) => requests.push(request.url()));
  await page.route(`**/api/links/${code}`, async (route) => {
    urlAtApiRequest = page.url();
    expect(route.request().headers().authorization).toBe(`Bearer ${token}`);
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(details) });
  });

  await page.goto(`/manage/${code}#token=${token}`);
  await expect(page.locator("#manage-status")).toContainText("accepted");
  await expect(page.locator("#extension-authorization")).toContainText("Authorized maximum: 30 days");
  await expect(page.locator("#extension-status")).toContainText("cannot extend beyond 30 days");
  await expect(page.locator("#extend-days")).toBeHidden();
  await expect(page.locator("#extend")).toBeHidden();
  await expect(page.locator("#delete")).toBeVisible();
  expect(new URL(page.url()).hash).toBe("");
  expect(new URL(urlAtApiRequest).hash).toBe("");
  expect(requests.filter((url) => new URL(url).hostname !== "127.0.0.1")).toEqual([]);
  expect(requests.some((url) => url.includes("/api/config"))).toBe(false);
  expect(requests.some((url) => url.includes("challenges.cloudflare.com"))).toBe(false);
});

test("sticky intro does not overlap the data policy", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 600 });
  await page.route("**/api/config", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ localBypass: true }) }));
  await page.goto("/");
  await page.evaluate("window.scrollTo(0, document.body.scrollHeight)");
  const intro = await page.locator(".intro").boundingBox();
  const policy = await page.locator(".data-policy").boundingBox();
  expect(intro).not.toBeNull();
  expect(policy).not.toBeNull();
  expect(intro!.y + intro!.height).toBeLessThanOrEqual(policy!.y);
});

test("management shows only valid extensions within the original authorization", async ({ page }) => {
  await page.route(`**/api/links/${code}`, (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ ...details, lifetimeDays: 1, expiresAt: "2026-08-24T00:00:00.000Z" }),
  }));
  await page.goto(`/manage/${code}#token=${token}`);
  await expect(page.locator("#extension-authorization")).toContainText("Authorized maximum: 30 days");
  expect(await page.locator("#extend-days option").evaluateAll((options) => options.filter((option) => !option.hidden).map((option) => option.value))).toEqual(["7", "30"]);
  await expect(page.locator("#extend-days")).toBeVisible();
  await expect(page.locator("#extend")).toBeVisible();
  await expect(page.locator("#extension-status")).toBeEmpty();
});

test("deletion updates the nearby management controls and revoked state", async ({ page }) => {
  let revoked = false;
  await page.route(`**/api/links/${code}`, (route) => {
    if (route.request().method() === "DELETE") {
      revoked = true;
      return route.fulfill({ status: 202, contentType: "application/json", body: JSON.stringify({ revoked: true, notice: "Revocation accepted." }) });
    }
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ...details, status: revoked ? "revoked" : "active" }) });
  });
  page.once("dialog", (dialog) => dialog.accept());
  await page.goto(`/manage/${code}#token=${token}`);
  await page.locator("#delete").click();
  await expect(page.locator("#extension-status")).toContainText("Revocation accepted");
  await expect(page.locator("#delete")).toHaveText("Link deleted");
  await expect(page.locator("#delete")).toBeDisabled();
  await expect(page.locator("#extend-days")).toBeHidden();
  await expect(page.locator("#link-details")).toContainText("revoked");
});

test("creation leaves the challenged page before displaying the capability", async ({ page }) => {
  await page.route("**/api/config", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ localBypass: true }) }));
  await page.route("**/api/links", (route) => route.fulfill({
    status: 201,
    contentType: "application/json",
    body: JSON.stringify({ shortUrl: `https://shady.link/${code}`, expiresAt: details.expiresAt, managementUrl: `/manage/${code}#token=${token}` }),
  }));
  await page.route(`**/api/links/${code}`, (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(details) }));

  await page.goto("/");
  await page.locator("#destination").fill("https://example.com/path");
  await page.locator("#create-form button[type=submit]").click();
  await expect(page).toHaveURL(new RegExp(`/manage/${code}$`));
  await expect(page.locator("#management-url")).toContainText(`#token=${token}`);
  await expect(page.locator("#short-url")).toHaveAttribute("href", `https://test.shady.link/${code}`);
  expect(new URL(page.url()).hash).toBe("");
});

test("creation recovers its controls after a transport failure", async ({ page }) => {
  await page.route("**/api/config", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ localBypass: true }) }));
  await page.route("**/api/links", (route) => route.abort("failed"));
  await page.goto("/");
  await page.locator("#destination").fill("https://example.com/path");
  const submit = page.locator("#create-form button[type=submit]");
  await submit.click();
  await expect(page.locator("#create-status")).toContainText("could not complete");
  await expect(submit).toBeEnabled();
});

test("URL input preserves visible slashes by disabling font ligatures", async ({ page }) => {
  await page.route("**/api/config", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ localBypass: true }) }));
  await page.goto("/");
  const destination = page.locator("#destination");
  await destination.pressSequentially("https://");
  await expect(destination).toHaveValue("https://");
  expect(await destination.evaluate((element) => element.ownerDocument.defaultView?.getComputedStyle(element).getPropertyValue("font-variant-ligatures"))).toBe("none");
});

test("creation waits for an explicit Turnstile token and resets the same widget", async ({ page }) => {
  let requestToken: unknown;
  await page.route("**/api/config", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ localBypass: false, turnstileSiteKey: "test-site-key" }),
  }));
  await page.route("**/turnstile/v0/api.js?render=explicit", (route) => route.fulfill({
    status: 200,
    contentType: "application/javascript",
    body: `window.turnstile={render:function(container,options){window.__turnstileOptions=options;return "test-widget-id"},reset:function(id){window.__turnstileResetId=id}};`,
  }));
  await page.route("**/api/links", async (route) => {
    requestToken = (await route.request().postDataJSON()).turnstileToken;
    await route.fulfill({ status: 403, contentType: "application/json", body: JSON.stringify({ error: "Test rejection." }) });
  });

  await page.goto("/");
  const submit = page.locator("#create-form button[type=submit]");
  await page.waitForFunction("Boolean(window.__turnstileOptions)");
  await expect(submit).toBeDisabled();
  await page.evaluate("window.__turnstileOptions.callback('fresh-test-token')");
  await expect(submit).toBeEnabled();
  await page.locator("#destination").fill("https://example.com/path");
  await submit.click();
  await expect(page.locator("#create-status")).toContainText("Test rejection");
  expect(requestToken).toBe("fresh-test-token");
  expect(await page.evaluate("window.__turnstileResetId")).toBe("test-widget-id");
  await expect(submit).toBeDisabled();
});
