import fs from "node:fs";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { boot } from "./boot/plugin";

// The docs site's live demo (demo/): this panel with sample data. The site builds it
// (site/scripts/prepare.mjs); here, `npm run demo` serves it alone.
const version = /^version = "([^"]+)"/m.exec(fs.readFileSync(new URL("../../Cargo.toml", import.meta.url), "utf8"))?.[1];
if (!version) throw new Error("no version in Cargo.toml");

export default defineConfig({
  root: "demo",
  base: "./",
  publicDir: "../public",
  plugins: [react(), boot()],
  // The demo's servers run the version of this checkout.
  define: { __WORMHOLE_VERSION__: JSON.stringify(version) },
  build: { outDir: "../dist-demo", emptyOutDir: true, cssCodeSplit: false, chunkSizeWarningLimit: 1000 },
});
