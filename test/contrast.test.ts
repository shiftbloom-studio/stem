// SPDX-License-Identifier: MIT
// WCAG 2.1 AA over the colour pairs the pages really use, computed from the shipped CSS.
import { describe, it, expect } from "vitest";
import { css } from "../src/ui/layout";
import { kitCss } from "../src/ui/kit";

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
    ["ink on a good state", solid("ink"), solid("tint")],
    ["ink on a failure", solid("ink"), solid("bad-bg")],
    ["muted text on paper", on("ink60", paper), paper],
    ["muted text on panel", on("ink60", solid("warm")), solid("warm")],
    ["muted text on field", on("ink60", solid("field")), solid("field")],
    ["error on paper", solid("bad"), paper],
    ["error on panel", solid("bad"), solid("warm")],
    ["error on field", solid("bad"), solid("field")],
    ["what waits for you", solid("on-acc"), solid("acc")],
    ["what waits for you, hover", solid("on-acc"), solid("acc-hover")],
    ["button that can't be undone", WHITE, solid("bad-btn")],
    ["button that can't be undone, hover", WHITE, solid("bad-hover")],
    ["button label", WHITE, solid("btn")],
    ["button label, hover", WHITE, solid("btn-hover")],
    ["button label, active", WHITE, solid("btn-active")],
    ["button label, disabled", on("ink60", solid("btn-off")), solid("btn-off")],
    ["ghost button, hover", paper, solid("ink")],
    ["ghost button, active", paper, on("ink60", paper)],
    ["ghost button, disabled", on("ink60", paper), paper],
  ];
  it.each(text)("%s is at least 4.5:1", (_n, fg, bg) => {
    expect(ratio(fg, bg)).toBeGreaterThanOrEqual(4.5);
  });

  const nonText: [string, RGB, RGB][] = [
    ["focus ring on paper", solid("focus"), paper],
    ["focus ring on panel", solid("focus"), solid("warm")],
    ["button outline on paper", solid("edge"), paper],
    ["button outline on panel", solid("edge"), solid("warm")],
    ["ghost outline on paper", solid("ink"), paper],
    ["input border on field", solid("edge"), solid("field")],
    ["input border on paper", solid("edge"), paper],
    ["input border on panel", solid("edge"), solid("warm")],
    ["focus border on field", solid("act"), solid("field")],
  ];
  it.each(nonText)("%s is at least 3:1", (_n, fg, bg) => {
    expect(ratio(fg, bg)).toBeGreaterThanOrEqual(3);
  });

  // The side bar and the dark blocks of the dashboards set their own values for the same tokens.
  const dark = kitCss.match(/\.rail,\.ask,[^{]*\{([^}]*)\}/)![1];
  const rail = kitCss.match(/\n\.rail\{([^}]*)\}/)![1];
  const at = (css: string, name: string): RGB => {
    const m = css.match(new RegExp(`--${name}:(#[0-9A-Fa-f]{6})`));
    if (!m) throw new Error(`missing --${name}`);
    return rgb(m[1]);
  };
  it.each<[string, RGB, RGB, number]>([
    ["text in a dark block", at(dark, "ink"), solid("deep"), 4.5],
    ["muted text in a dark block", at(dark, "ink60"), solid("deep"), 4.5],
    ["heading in a dark block", solid("acc"), solid("deep"), 4.5],
    ["button label in a dark block", at(dark, "btn-ink"), at(dark, "btn"), 4.5],
    ["button outline in a dark block", at(dark, "edge"), solid("deep"), 3],
    ["focus ring in a dark block", at(dark, "focus"), solid("deep"), 3],
    ["side bar", at(dark, "ink"), solid("rail"), 4.5],
    ["side bar, who is signed in", at(rail, "ink60"), solid("rail"), 4.5],
    ["side bar, current area", at(dark, "ink"), at(rail, "warm"), 4.5],
  ])("%s is readable", (_n, fg, bg, least) => {
    expect(ratio(fg, bg)).toBeGreaterThanOrEqual(least);
  });
  it("the counts are readable on every shade", () => {
    const shades = [...kitCss.matchAll(/--bg:(#[0-9A-Fa-f]{6});--fg:(#[0-9A-Fa-f]{6})/g)];
    expect(shades.length).toBeGreaterThanOrEqual(9);
    for (const [, bg, fg] of shades) expect(ratio(rgb(fg), rgb(bg)), `${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5);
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
    expect(css).toMatch(/\.btn\.ghost:hover\{background:var\(--ink\);color:#222222\}/);
    expect(css).toMatch(/\.btn\.ghost:active\{background:var\(--ink60\);color:#222222\}/);
    expect(css).toMatch(/\.btn\.ghost\[disabled\]\{background:transparent;color:var\(--ink60\)/);
    expect(css).toMatch(/button:focus-visible,#resend-check:focus-visible\{outline:3px solid var\(--focus\)/);
    expect(css).toMatch(/\.btn\.ghost\[aria-disabled=true\]\{color:var\(--ink60\);box-shadow:inset 0 0 0 1px var\(--ink60\)\}/);
    expect(css).toMatch(/\.btn\.ghost\[aria-disabled=true\]:hover\{background:transparent;color:var\(--ink60\)\}/);
    expect(css).toMatch(/input,textarea,select\{[^}]*border:1px solid var\(--edge\)/);
  });
});
