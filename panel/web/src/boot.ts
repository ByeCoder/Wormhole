// The loading screen that is in the page before this code is (../boot). Here it is told what to
// say while the panel looks up the session, and taken away when a screen stands behind it.

interface BootScreen {
  say: (text: string, label?: string, act?: () => void) => void;
  end: () => boolean;
}

const screen = () => (window as { wormholeBoot?: BootScreen }).wormholeBoot;

/** A line under the scene; empty: none. */
export const bootSay = (text: string) => screen()?.say(text);

/** Says what is wrong, and waits: until the button is pressed, or for `ms`. */
export const bootRetry = (text: string, label: string, ms: number) =>
  new Promise<void>((resolve) => {
    screen()?.say(text, label, resolve);
    setTimeout(resolve, ms);
  });

let left = false;

/**
 * Hands over to the screen that is up now. It first waits briefly for fonts to settle so letters
 * do not jump after the curtain lifts.
 */
export async function bootDone(to: "login" | "app") {
  const el = document.getElementById("boot");
  if (left || !el) return;
  left = true;
  void document.body.offsetHeight;
  await Promise.race([document.fonts?.ready, new Promise((r) => setTimeout(r, 450))]);
  if (screen()?.end() === false) return;
  el.classList.add("is-off", `to-${to}`);
  setTimeout(() => el.remove(), 600);
}
