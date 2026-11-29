import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  const isBrowserFixture = mode === "browser-fixture";
  return {
    plugins: [react()],
    base: "./",
    define: {
      __STUDIO_ADAPTER_MODE__: JSON.stringify(
        isBrowserFixture ? "browser-fixture" : "tauri",
      ),
    },
    build: {
      outDir: isBrowserFixture ? "dist-browser-fixture" : "dist",
      emptyOutDir: true,
      target: "es2022",
      minify: "esbuild",
      sourcemap: false,
      cssCodeSplit: false,
      rollupOptions: {
        output: {
          entryFileNames: "assets/index.js",
          chunkFileNames: "assets/[name].js",
          assetFileNames: (assetInfo) => {
            const name = assetInfo.names?.[0] ?? assetInfo.name ?? "";
            if (name.endsWith(".css")) {
              return "assets/style.css";
            }
            return "assets/[name][extname]";
          },
        },
      },
    },
  };
});
