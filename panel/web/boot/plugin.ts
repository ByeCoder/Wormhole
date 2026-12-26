import fs from "node:fs";
import { transformWithEsbuild } from "vite";
import type { Plugin } from "vite";

const read = (name: string) => fs.readFileSync(new URL(name, import.meta.url), "utf8");

/**
 * Puts the loading screen into the page itself (`<!-- boot:head -->`, `<!-- boot:body -->`), so
 * the very first paint has it. The app's stylesheet would hold that paint back from the head:
 * it goes to the end of the body, where it only holds back the app's own code.
 */
export function boot(): Plugin {
  return {
    name: "wormhole-boot",
    transformIndexHtml: {
      order: "post",
      async handler(page) {
        const css = await transformWithEsbuild(read("./boot.css"), "boot.css", {
          minify: true,
          target: ["chrome100", "safari15", "firefox100"],
          sourcemap: false,
        });
        const js = await transformWithEsbuild(read("./boot.js"), "boot.js", {
          minify: true,
          target: "es2020",
          sourcemap: false,
        });
        const body = read("./boot.html").replace(/<!--[\s\S]*?-->/g, "").replace(/>\s+</g, "><").trim();
        const sheets: string[] = [];
        let html = page.replace(/[ \t]*<link rel="stylesheet"[^>]*>\n?/g, (tag) => {
          sheets.push(tag.trim());
          return "";
        });
        for (const [mark, text] of [
          ["<!-- boot:head -->", `<style>${css.code.trim()}</style>\n    <script>${js.code.trim()}</script>`],
          ["<!-- boot:body -->", body],
          ["</body>", `${sheets.map((s) => `  ${s}\n  `).join("")}</body>`],
        ]) {
          if (!html.includes(mark)) throw new Error(`no ${mark} in the page`);
          html = html.replace(mark, () => text);
        }
        return html;
      },
    },
  };
}
