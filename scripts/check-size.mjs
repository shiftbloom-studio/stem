// SPDX-License-Identifier: MIT
// Size budget for the Worker bundle (gzip, what Cloudflare counts against its limit) and the browser
// bundle. Reads the output of `npm run build` (the dry-run) and fails above the budget.
// Raise a budget on purpose, in the same change that grows the bundle.
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

const BUDGETS = [
  // Worker: about 795 kB gzip at the time of writing. About 25% headroom.
  { name: "worker (gzip)", file: ".wrangler/dry-run/index.js", gzip: true, max: 1_000_000 },
  // Browser app: 81 kB at the time of writing. About 25% headroom.
  { name: "browser app", file: "public/assets/app.js", gzip: false, max: 100_000 },
];

let failed = false;
for (const b of BUDGETS) {
  let data;
  try {
    data = readFileSync(b.file);
  } catch {
    console.error(`${b.name}: ${b.file} not found. Run \`npm run build\` first.`);
    process.exit(1);
  }
  const size = b.gzip ? gzipSync(data, { level: 9 }).length : data.length;
  const ok = size <= b.max;
  console.log(`${ok ? "ok  " : "FAIL"} ${b.name}: ${size} bytes (budget ${b.max})`);
  if (!ok) failed = true;
}
process.exit(failed ? 1 : 0);
