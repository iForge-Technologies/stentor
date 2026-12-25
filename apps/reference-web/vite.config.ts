import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const rootDir = import.meta.dirname;

export default defineConfig({
  plugins: [react()],
  resolve: {
    dedupe: ["react", "react-dom"],
    alias: {
      "@stentor/ui": path.resolve(rootDir, "../../ui/src"),
      "@stentor/web": path.resolve(rootDir, "../../sdks/web/src"),
    },
  },
  optimizeDeps: {
    exclude: ["stentor-client-wasm"],
  },
  worker: {
    format: "es",
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (
            id.includes("node_modules/react/") ||
            id.includes("node_modules/react-dom/") ||
            id.includes("node_modules/scheduler/")
          ) {
            return "vendor-react";
          }
          if (
            id.includes("/sdks/web/src/calls") ||
            id.includes("\\sdks\\web\\src\\calls") ||
            id.includes("/sdks/web/src/group_calls") ||
            id.includes("\\sdks\\web\\src\\group_calls")
          ) {
            return "vendor-rtc";
          }
          return undefined;
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/v1": {
        target: "http://127.0.0.1:8443",
        changeOrigin: true,
        ws: true,
      },
      "/healthz": "http://127.0.0.1:8443",
      "/readyz": "http://127.0.0.1:8443",
    },
  },
});
