import { expect, test } from "@playwright/test";
import { signIn } from "./helpers";
import { readStack } from "./stack";

// The first load: the loading screen is in the page itself (panel/web/boot), so it must stand
// there, in the saved look, before the panel's code and styles have come.

for (const theme of ["night", "dawn"] as const) {
  test(`the first paint has the saved look with nothing else loaded (${theme})`, async ({ browser }) => {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: theme === "night" ? "light" : "dark" });
    const page = await context.newPage();
    const refused: string[] = [];
    page.on("console", (m) => /Content Security Policy/i.test(m.text()) && refused.push(m.text()));
    await page.addInitScript((t) => {
      localStorage.setItem("wormhole.lang", "en");
      localStorage.setItem("wormhole.theme", t);
    }, theme);
    await page.route("**/assets/**", () => {}); // never answered
    await page.goto(readStack().base, { waitUntil: "commit" });
    await expect(page.locator("#boot .b-brand")).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
    await expect(page.locator("html")).toHaveCSS("background-color", theme === "night" ? "rgb(4, 2, 15)" : "rgb(241, 238, 255)");
    await expect.poll(() => page.evaluate(() => performance.getEntriesByName("first-contentful-paint").length)).toBe(1);
    expect(refused).toEqual([]);
    await context.close();
  });
}

test("a tab opened with a session goes to the panel with no light over it", async ({ page }) => {
  await signIn(page);
  await page.reload();
  await expect(page.locator("#app .rail")).toBeVisible();
  await expect(page.locator("#app")).not.toHaveClass(/is-rising/);
  await expect(page.locator("#boot")).toHaveCount(0);
});

test("a panel file that does not come is said, with a way to load again", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("wormhole.lang", "en"));
  await page.route("**/assets/*.js", (r) => r.abort());
  await page.goto(readStack().base);
  await expect(page.locator("#boot-text")).toContainText("did not load");
  await page.unroute("**/assets/*.js");
  await page.locator("#boot-act").click();
  await expect(page.locator("#login")).toBeVisible();
  await expect(page.locator("#boot")).toHaveCount(0);
});

test("a panel that does not answer is asked again, not taken for one without a password", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("wormhole.lang", "en"));
  let down = true;
  await page.route("**/api/session", (r) => (down ? r.abort() : r.continue()));
  await page.goto(readStack().base);
  await expect(page.locator("#boot-text")).toContainText("does not answer");
  await expect(page.locator("#login")).toHaveCount(0);
  down = false;
  await expect(page.locator("#login")).toBeVisible();
  await expect(page.locator("#boot")).toHaveCount(0);
});
