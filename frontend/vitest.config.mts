import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

export default defineConfig({
  // vitest 4 runs on vite 8, which transforms with oxc instead of esbuild. tsconfig keeps
  // jsx "preserve" for Next, so tests set the automatic React runtime here.
  oxc: { jsx: { runtime: "automatic" } },
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./vitest.setup.ts"],
    include: ["src/**/*.test.{ts,tsx}", "mock/**/*.test.mjs"],
    css: false,
  },
});
