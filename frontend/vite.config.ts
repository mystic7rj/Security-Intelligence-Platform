import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In dev the browser talks to the Vite server same-origin; /api is proxied to
// the FastAPI backend so there are no CORS concerns during development.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: true,
      },
    },
  },
});
