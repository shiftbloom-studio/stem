// SPDX-License-Identifier: MIT
// Types for the workerd lane: what `env` from "cloudflare:workers" holds, and the cloudflare:test module.
/// <reference types="@cloudflare/vitest-plugin/types" />
import type { D1Migration } from "cloudflare:test";
import type { Env as StemEnv } from "../../src/env";

declare global {
  namespace Cloudflare {
    interface Env extends StemEnv {
      TEST_MIGRATIONS: D1Migration[];
    }
  }
}
