// SPDX-License-Identifier: MIT
// WCAG 2.1 AA over the colour pairs the pages really use, computed from the shipped CSS.
import { describe, it, expect } from "vitest";
import { css } from "../src/ui/layout";

type RGB = [number, number, number];
const root = css.match(/:root\{([^}]*)\}/)![1];
const token = (name: string): string => {
  const m = root.match(new RegExp(`--${name}:([^;]+)`));
  if (!m) throw new Error(`missing token --${name}`);
  return m[1].trim();
};

/** Parses #rrggbb or rgba(r,g,b,a) and flattens any alpha onto `under`. */
function rgb(value: string, under: RGB = [255, 255, 255]): RGB {
  if (value.startsWith("#")) return [1, 3, 5].map((i) => parseInt(value.slice(i, i + 2), 16)) as RGB;
  const m = value.match(/rgba\((\d+),(\d+),(\d+),([\d.]+)\)/);
  if (!m) throw new Error(`cannot parse ${value}`);
  const a = Number(m[4]);
  return [0, 1, 2].map((i) => Math.round(Number(m[i + 1]) * a + under[i] * (1 - a))) as RGB;
}
const lum = ([r, g, b]: RGB) => {
  const f = (c: number) => ((c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
};
export const ratio = (a: RGB, b: RGB) => {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};
const solid = (n: string): RGB => rgb(token(n));
const paper = solid("paper");
const on = (n: string, under: RGB) => rgb(token(n), under);
const WHITE: RGB = [255, 255, 255];

describe("contrast (WCAG AA)", () => {
  const text: [string, RGB, RGB][] = [
    ["ink on paper", solid("ink"), paper],
    ["ink on panel", solid("ink"), solid("warm")],
    ["ink on field", solid("ink"), solid("field")],
    ["muted text on paper", on("ink60", paper), paper],
    ["muted text on panel", on("ink60", solid("warm")), solid("warm")],
    ["divider label on paper", on("ink60", paper), paper],
    ["link/error on paper", solid("root"), paper],
    ["link/error on panel", solid("root"), solid("warm")],
    ["pill on blush", solid("root"), solid("blush")],
    ["button label", WHITE, solid("btn")],
    ["button label, hover", WHITE, solid("btn-hover")],
    ["button label, active", WHITE, solid("btn-active")],
    ["button label, disabled", on("ink60", solid("btn-off")), solid("btn-off")],
    ["ghost button, hover", WHITE, solid("ink")],
    ["ghost button, active", WHITE, on("ink60", paper)],
    ["ghost button, disabled", on("ink60", paper), paper],
  ];
  it.each(text)("%s is at least 4.5:1", (_n, fg, bg) => {
    expect(ratio(fg, bg)).toBeGreaterThanOrEqual(4.5);
  });

  const nonText: [string, RGB, RGB][] = [
    ["focus ring on paper", solid("root"), paper],
    ["focus ring on panel", solid("root"), solid("warm")],
    ["button on paper", solid("btn"), paper],
    ["button on panel", solid("btn"), solid("warm")],
    ["ghost outline on paper", solid("ink"), paper],
    ["input border on field", on("ink60", solid("field")), solid("field")],
    ["input border on paper", on("ink60", solid("field")), paper],
    ["input border on panel", on("ink60", solid("field")), solid("warm")],
    ["focus border on field", solid("bloom"), solid("field")],
  ];
  it.each(nonText)("%s is at least 3:1", (_n, fg, bg) => {
    expect(ratio(fg, bg)).toBeGreaterThanOrEqual(3);
  });

  it("keeps every button state visibly different", () => {
    const states = ["btn", "btn-hover", "btn-active", "btn-off"].map(solid);
    for (let i = 0; i < states.length; i++)
      for (let j = i + 1; j < states.length; j++) expect(ratio(states[i], states[j])).toBeGreaterThanOrEqual(1.15);
  });

  it("wires the primary button to the tokens", () => {
    expect(css).toMatch(/\.btn\{[^}]*background:var\(--btn\);color:#fff/);
    expect(css).toMatch(/\.btn:hover\{background:var\(--btn-hover\)/);
    expect(css).toMatch(/\.btn\[disabled\]\{background:var\(--btn-off\)/);
  });

  it("wires the ghost button states, the focus ring and the input border to the tokens", () => {
    expect(css).toMatch(/\.btn\.ghost:hover\{background:var\(--ink\);color:#fff\}/);
    expect(css).toMatch(/\.btn\.ghost:active\{background:var\(--ink60\);color:#fff\}/);
    expect(css).toMatch(/\.btn\.ghost\[disabled\]\{background:transparent;color:var\(--ink60\)/);
    expect(css).toMatch(/button:focus-visible,#resend-check:focus-visible\{outline:2px solid var\(--root\)/);
    expect(css).toMatch(/\.btn\.ghost\[aria-disabled=true\]\{color:var\(--ink60\);box-shadow:inset 0 0 0 1px var\(--ink60\)\}/);
    expect(css).toMatch(/\.btn\.ghost\[aria-disabled=true\]:hover\{background:transparent;color:var\(--ink60\)\}/);
    expect(css).toMatch(/input,textarea,select\{[^}]*border:1px solid var\(--ink60\)/);
  });
});
