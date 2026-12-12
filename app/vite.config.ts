import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Tauri 开发约定：固定端口、只监听本机、不清屏，忽略 src-tauri 目录变更。
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    host: "127.0.0.1",
    port: 1420,
    strictPort: true,
    watch: { ignored: ["**/src-tauri/**"] },
  },
  build: {
    outDir: "dist",
    target: "es2022",
  },
});
