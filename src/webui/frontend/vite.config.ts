import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

// Backend static allowlist (src/webui/backend/lapis_ui/templates.py) strictly serves
// only dist/assets/app.js, dist/assets/app.css, and dist/assets/licenses.md.
// Keep single-entry bundle so CSP3 & authenticated static asset allowlist remain 100% intact.
export default defineConfig({
  base: "/static/dist/",
  plugins: [tailwindcss()],
  build: {
    outDir: "../static/dist",
    emptyOutDir: true,
    cssCodeSplit: false,
    chunkSizeWarningLimit: 700,
    license: { fileName: "assets/licenses.md" },
    rollupOptions: {
      input: "src/main.tsx",
      output: {
        entryFileNames: "assets/app.js",
        assetFileNames: "assets/app[extname]",
      },
    },
  },
});
