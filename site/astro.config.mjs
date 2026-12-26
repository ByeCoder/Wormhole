import fs from "node:fs";
import { defineConfig } from "astro/config";
import sitemap from "@astrojs/sitemap";
import { unified } from "@astrojs/markdown-remark";
import { remarkDocLinks } from "./src/plugins/remark-doc-links.mjs";
import { remarkReleaseVersion } from "./src/plugins/remark-release-version.mjs";

const base = "/Wormhole";
// The version on the site is the program's, from the workspace manifest.
const version = /^version = "([^"]+)"/m.exec(fs.readFileSync(new URL("../Cargo.toml", import.meta.url), "utf8"))?.[1] ?? "";
const downloadsFile = new URL("./.downloads.json", import.meta.url);
const downloads = fs.existsSync(downloadsFile) ? JSON.parse(fs.readFileSync(downloadsFile, "utf8")).total : null;

export default defineConfig({
  site: "https://byecoder.github.io",
  base,
  trailingSlash: "always",
  build: { format: "directory" },
  integrations: [sitemap()],
  markdown: {
    // The text stays as written: no curly quotes or dashes made from the docs' plain ones.
    processor: unified({
      remarkPlugins: [
        [remarkDocLinks, { base, repo: "https://github.com/ByeCoder/Wormhole" }],
        [remarkReleaseVersion, { version }],
      ],
      smartypants: false,
    }),
    shikiConfig: {
      themes: { night: "github-dark-high-contrast", dawn: "github-light-high-contrast" },
      defaultColor: false,
    },
  },
  vite: { server: { fs: { allow: [".."] } }, define: { __WORMHOLE_VERSION__: JSON.stringify(version), __WORMHOLE_DOWNLOADS__: JSON.stringify(downloads) } },
});
