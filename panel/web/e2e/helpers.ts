import { expect } from "@playwright/test";
import type { Page } from "@playwright/test";
import { newLink } from "./stack";

/** English, the low-power look (no long animations), and a fresh one-time link. */
export async function signIn(page: Page, opts: { lang?: "en" | "fa"; theme?: "night" | "dawn" } = {}) {
  await page.addInitScript(
    ([lang, theme]) => {
      // Only what the person has not chosen yet: a reload must keep their choice.
      const put = (k: string, v: string) => localStorage.getItem(k) === null && localStorage.setItem(k, v);
      put("wormhole.lang", lang);
      put("wormhole.theme", theme);
      put("wormhole.low", "1");
    },
    [opts.lang ?? "en", opts.theme ?? "night"],
  );
  await page.goto(newLink());
  await expect(page.locator("#app .rail")).toBeVisible({ timeout: 30_000 });
}

/** The pages by the order of the rail: map, servers, tunnels, networks, logs, settings. */
export const PAGES = ["map", "servers", "tunnels", "networks", "logs", "settings"] as const;

export async function goTo(page: Page, name: (typeof PAGES)[number]) {
  await expect(page.locator(".rail-item").first()).toBeVisible({ timeout: 30_000 });
  const item = page.locator(".rail-item:not(.rail-extra)").nth(PAGES.indexOf(name));
  if (await item.isVisible()) await item.click();
  else {
    // on a phone the logs and the settings are under More
    await page.locator(".rail-more").click();
    await page.locator(".more-list .more-row").nth(PAGES.indexOf(name) - PAGES.indexOf("logs")).click();
    await expect(page.locator(".dialog")).toHaveCount(0);
  }
  await expect(page.locator(".page.is-on").first()).toBeVisible();
}
