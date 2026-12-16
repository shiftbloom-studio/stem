// SPDX-License-Identifier: MIT
// Two vitest projects. "node": every test in test/, fast, with stand-ins for the runtime (test/support.ts).
// "workerd": test/workerd/, inside the real Workers runtime with the real bindings (D1, Durable Object,
// ASSETS, rate limiters). Only tests that Node cannot prove belong there, see README "Tests".
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    projects: [
      {
        resolve: { alias: { "cloudflare:workers": resolve("test/cloudflare-workers.ts") } },
        test: { name: "node", environment: "node", include: ["test/**/*.test.ts"], exclude: ["test/workerd/**", "**/node_modules/**"], testTimeout: 20000 },
      },
      {
        plugins: [
          cloudflareTest(async () => {
            // The same config `npm run dev` uses: example values, no account, nothing remote.
            execFileSync(process.execPath, ["scripts/render-config.mjs", "--example"], { stdio: "ignore" });
            return {
              wrangler: { configPath: "./wrangler.local.jsonc" },
              miniflare: {
                // An app Worker's view of the gateway: service bindings to stem's own entrypoint, with props.
                // The service is named like the Worker under test ("name" in wrangler.jsonc); the plugin resolves it to itself.
                serviceBindings: {
                  GATEWAY: { name: "stem", entrypoint: "AppGateway", props: { app: "demo-app" } },
                  GATEWAY_NO_APP: { name: "stem", entrypoint: "AppGateway" },
                  // The suite Worker's view of the admin gateway, and another app trying the same entrypoint.
                  ADMIN: { name: "stem", entrypoint: "AdminGateway", props: { app: "canopy" } },
                  ADMIN_OTHER: { name: "stem", entrypoint: "AdminGateway", props: { app: "demo-app" } },
                },
                bindings: {
                  // Synthetic values for tests only.
                  BETTER_AUTH_SECRET: "workerd-lane-test-secret-0123456789abcdef",
                  OPERATOR_TOKEN: "op_" + "w".repeat(40),
                  ADMIN_APP: "canopy",
                  TEST_MIGRATIONS: await readD1Migrations("migrations"),
                },
              },
            };
          }),
        ],
        test: { name: "workerd", include: ["test/workerd/**/*.test.ts"], setupFiles: ["./test/workerd/setup.ts"], testTimeout: 20000 },
      },
    ],
  },
});
