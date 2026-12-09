// SPDX-License-Identifier: MIT
// Applies the repo's real migrations to the real (local) D1 before each test file.
import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";

await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
