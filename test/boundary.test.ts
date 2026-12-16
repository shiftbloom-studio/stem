// SPDX-License-Identifier: MIT
// The line between the identity provider and the suite (src/suite/): the suite may import from stem, stem never
// imports from the suite. The two entries are the exception, one import each: the Worker's entry takes the suite's
// extension, the browser bundle's entry takes the suite's browser code. Everything else goes through src/extensions.ts.
import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, posix, sep } from "node:path";

const SRC = "src";
const SUITE = "src/suite";
/** The only imports that may cross the line, as importer -> imported module. */
const ALLOWED = new Map([
  ["src/index.ts", "src/suite"],
  ["src/client/app.ts", "src/suite/client"],
]);

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith(".ts") ? [join(dir, e.name).split(sep).join("/")] : []));

/** Every module a file names: `from "x"`, `import "x"` and `import("x")`. Relative ones as paths from the repo root. */
function imports(file: string): string[] {
  const out: string[] = [];
  for (const m of readFileSync(file, "utf8").matchAll(/\b(?:from|import)\s*\(?\s*["']([^"']+)["']/g)) {
    if (m[1].startsWith(".")) out.push(posix.normalize(posix.join(dirname(file), m[1])));
  }
  return out;
}

const inSuite = (path: string) => path === SUITE || path.startsWith(`${SUITE}/`);

describe("the suite boundary", () => {
  const all = files(SRC);
  const crossing = all.filter((f) => !inSuite(f)).flatMap((f) => imports(f).filter(inSuite).map((to) => [f, to] as const));

  it("finds the source files and their imports", () => {
    expect(all.length).toBeGreaterThan(50);
    expect(all.some(inSuite)).toBe(true);
    expect(imports("src/index.ts")).toContain("src/auth");
  });

  it("stem imports from the suite only at its two entries", () => {
    expect(crossing.filter(([from, to]) => ALLOWED.get(from) !== to)).toEqual([]);
  });

  it("both entries still take the suite in", () => {
    expect(crossing.map(([from, to]) => `${from} -> ${to}`).sort()).toEqual([...ALLOWED].map(([from, to]) => `${from} -> ${to}`).sort());
  });
});
