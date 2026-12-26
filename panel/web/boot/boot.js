// Runs in the page's head, before anything is painted: the saved look (the same keys and
// defaults as src/store.tsx), and what to say if the panel's code is late or never comes.
// The panel allows this script by its hash (page_policy in panel/src/http.rs).
(() => {
  const html = document.documentElement;
  const saved = (key) => {
    try {
      return localStorage.getItem(key);
    } catch {
      return null; // storage may be blocked
    }
  };
  const en = saved("wormhole.lang") === "en";
  const dawn = saved("wormhole.theme") === "dawn";
  const low = saved("wormhole.low");
  const isLow = low === "1" || (low !== "0" && matchMedia("(prefers-reduced-motion: reduce)").matches);
  html.lang = en ? "en" : "fa";
  html.dir = en ? "ltr" : "rtl";
  html.dataset.theme = dawn ? "dawn" : "night";
  html.dataset.low = isLow ? "1" : "0";
  if (dawn) {
    const tc = document.querySelector('meta[name="theme-color"]');
    const cs = document.querySelector('meta[name="color-scheme"]');
    if (tc) tc.content = "#f1eeff";
    if (cs) cs.content = "light";
  }

  const T = en
    ? { slow: "The connection is slow. Still loading…", failed: "The panel did not load completely. Check the connection and try again.", again: "Load again" }
    : { slow: "اتصال کند است. هنوز در حال بارگذاری…", failed: "پنل کامل بارگذاری نشد. اتصال را بررسی کنید و دوباره امتحان کنید.", again: "بارگذاری دوباره" };

  let broken = false;
  const say = (text, label, act) => {
    const p = document.getElementById("boot-text");
    const button = document.getElementById("boot-act");
    if (!p || !button || broken) return;
    p.textContent = text;
    button.hidden = !label;
    button.textContent = label || "";
    button.onclick = act || null;
  };
  const fail = () => {
    say(T.failed, T.again, () => location.reload());
  };
  const late = setTimeout(() => {
    if (!document.getElementById("boot-text")?.textContent) say(T.slow, T.again, () => location.reload());
  }, 10000);

  const onError = (e) => {
    const el = e.target;
    const file = el instanceof HTMLScriptElement || (el instanceof HTMLLinkElement && el.rel === "stylesheet");
    if (!file && el !== window) return; // a picture: the panel does without
    const now = () => {
      fail();
      // Without a file of its own the panel cannot come up; after an error it still may.
      broken ||= file;
    };
    if (document.getElementById("boot-act")) now();
    else addEventListener("DOMContentLoaded", now, { once: true });
  };
  addEventListener("error", onError, true);

  // For src/boot.ts, when the panel is up.
  window.wormholeBoot = {
    say,
    /** Nothing here has a say any more; false if the panel must not be shown. */
    end() {
      if (broken) return false;
      clearTimeout(late);
      removeEventListener("error", onError, true);
      return true;
    },
  };
})();
