import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globals: true,
    environment: "node",
    include: [
      "packages/**/*.test.ts",
      "packages/**/*.spec.ts",
      "packages/**/*.property.ts",
      "app/**/domain/**/*.test.ts",
      "app/**/entrypoints/**/*.test.ts",
    ],
    exclude: ["**/node_modules/**", "**/dist/**"],
    coverage: {
      provider: "v8",
      reporter: ["text", "json", "html"],
      include: ["packages/*/src/**/*.ts"],
      exclude: ["**/*.test.ts", "**/*.spec.ts", "**/index.ts"],
      thresholds: {
        // Per-package thresholds: detection packages hold 90%+, others ratcheted to current levels
        "packages/core/src/nrd/**": {
          lines: 95,
          functions: 95,
          branches: 95,
          statements: 95,
        },
        "packages/core/src/typosquat/**": {
          lines: 95,
          functions: 95,
          branches: 95,
          statements: 95,
        },
        "packages/core/src/detectors/**": {
          lines: 90,
          functions: 90,
          branches: 85,
          statements: 90,
        },
        "packages/core/src/ai-detector/**": {
          lines: 70,
          functions: 70,
          branches: 60,
          statements: 70,
        },
        "packages/core/src/data-export/**": {
          lines: 75,
          functions: 65,
          branches: 65,
          statements: 75,
        },
        "packages/core/src/extension-runtime/**": {
          lines: 65,
          functions: 70,
          branches: 65,
          statements: 65,
        },
        // Ratcheted to current coverage (5% floor below actuals) — raise as tests are added
        "packages/core/src/csp/**": {
          lines: 75,
          functions: 55,
          branches: 55,
          statements: 75,
        },
        "packages/core/src/alerts/**": {
          lines: 70,
          functions: 45,
          branches: 45,
          statements: 70,
        },
        "packages/core/src/extension-analyzers/**": {
          lines: 75,
          functions: 70,
          branches: 75,
          statements: 75,
        },
        "packages/core/src/main-world-hooks/**": {
          lines: 5,
          functions: 5,
          branches: 5,
          statements: 5,
        },
      },
    },
  },
});
