import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  optimizeDeps: {
    exclude: ["stentor-client-wasm"],
  },
  server: {
    port: 5173,
    proxy: {
      "/v1": {
        target: "__STENTOR_SERVER_URL__",
        changeOrigin: true,
        ws: true,
      },
      "/healthz": "__STENTOR_SERVER_URL__",
      "/readyz": "__STENTOR_SERVER_URL__",
    },
  },
});
