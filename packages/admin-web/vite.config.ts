import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Admin server binding: private WireGuard / SSH tunnel only, never public.
const apiTarget = "http://127.0.0.1:8121";

export default defineConfig({
  base: "/",
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": {
        target: apiTarget,
        changeOrigin: false,
        // SSE (/api/events) must stream frame by frame: no compression, no buffering.
        configure: (proxy) => {
          proxy.on("proxyReq", (request) => {
            request.setHeader("accept-encoding", "identity");
          });
        },
      },
    },
  },
});
