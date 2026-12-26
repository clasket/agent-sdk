import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

export default defineConfig({
  resolve: {
    alias: {
      "@clasket/crypto": fileURLToPath(
        new URL("../clasket-v0.86/src/apps/web/packages/crypto/src/index.ts", import.meta.url),
      ),
      // Lets tests import the web v0.74 @clasket/crypto build for interop checks.
      "@clasket/brand": fileURLToPath(
        new URL("../clasket-v0.86/src/apps/web/packages/brand/src/index.ts", import.meta.url),
      ),
    },
  },
  test: {
    environment: "node",
    testTimeout: 30_000,
    include: ["tests/**/*.test.ts"],
  },
});
