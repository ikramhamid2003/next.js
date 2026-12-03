/**
 * Vitest configuration for the unit test suite.
 *
 * Mirrors the "@/*" path alias from tsconfig.json so the tests can import from
 * "@/lib/..." and "@/types/...", and runs the suite in the Node environment —
 * the code under test uses node:dns, which is not available in a browser-like
 * environment.
 */

import path from "node:path";
import { defineConfig } from "vitest/config";

/** The Vitest configuration: path aliases, test environment and test discovery. */
export default defineConfig({
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "."),
    },
  },
  test: {
    environment: "node",
  },
});
