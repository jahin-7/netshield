import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The dashboard is served by netshieldd, which also serves /api. In development
// Vite proxies /api to a locally running netshieldd.
export default defineConfig({
  plugins: [react()],
  server: { host: "127.0.0.1", port: 5173, proxy: { "/api": "http://127.0.0.1:8480" } },
  build: { sourcemap: false, target: "es2022" },
  test: { environment: "jsdom", include: ["src/**/*.test.{ts,tsx}"] },
});
