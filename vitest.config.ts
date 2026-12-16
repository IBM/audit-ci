import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    coverage: {
      provider: "v8",
      exclude: ["test/**"],
      thresholds: {
        branches: 95,
        functions: 98,
        lines: 98,
        statements: 98,
      },
    },
    globalSetup: "./test/fixture-setup.ts",
  },
});
