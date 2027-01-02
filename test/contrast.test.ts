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
    ["running text on paper", solid("text"), paper],
    ["running text on panel", solid("text"), solid("warm")],
    ["running text on field", solid("text"), solid("field")],
    ["running text on a good state", solid("text"), solid("tint")],
    ["running text on a failure", solid("text"), solid("bad-bg")],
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
    ["button outline on paper", solid("btn-edge"), paper],
    ["button outline on panel", solid("btn-edge"), solid("warm")],
    ["quiet button outline on paper", solid("edge"), paper],
    ["quiet button outline on panel", solid("edge"), solid("warm")],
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
    ["side bar, the current area", at(dark, "ink"), solid("rail"), 4.5],
    ["side bar, the other areas and who is signed in", at(rail, "ink60"), solid("rail"), 4.5],
    ["side bar, the mark of the current area", solid("acc"), solid("rail"), 3],
    ["side bar, the letter of who is signed in", solid("acc"), solid("deep-hover"), 4.5],
    ["chosen filter or page", solid("ink"), solid("tint"), 4.5],
    ["outline of the chosen filter or page", solid("acc"), solid("tint"), 3],
    ["the dot of a good state", solid("act"), solid("tint"), 3],
  ])("%s is readable", (_n, fg, bg, least) => {
    expect(ratio(fg, bg)).toBeGreaterThanOrEqual(least);
  });
  // The counts sit in one band of deep blue, and a linked one lifts under the pointer. A zero is large text that steps back.
  // Under a request that waits, the band takes the grey of a card and lifts to the tint.
  it.each<[string, RGB, RGB, number]>([
    ["a count", WHITE, solid("deep"), 4.5],
    ["a count under the pointer", WHITE, solid("deep-hover"), 4.5],
    ["a count of zero", solid("deep-dim"), solid("deep"), 3],
    ["a count of zero under the pointer", solid("deep-dim"), solid("deep-hover"), 3],
    ["the words around a count", solid("on-deep"), solid("deep"), 4.5],
    ["the words around a count, under the pointer", solid("on-deep"), solid("deep-hover"), 4.5],
    ["a count in the grey band", WHITE, solid("warm"), 4.5],
    ["a count in the grey band under the pointer", WHITE, solid("tint"), 4.5],
    ["the words and a zero in the grey band", solid("ink60"), solid("warm"), 4.5],
    ["the words and a zero in the grey band under the pointer", solid("ink60"), solid("tint"), 4.5],
  ])("%s is readable", (_n, fg, bg, least) => {
    expect(ratio(fg, bg)).toBeGreaterThanOrEqual(least);
  });
  it("wires the counts and the side bar to the tokens", () => {
    expect(kitCss).toMatch(/\.stats\{--cell:var\(--deep\);--cell-up:var\(--deep-hover\);--rule:var\(--deep-line\);--word:var\(--on-deep\);--nil:var\(--deep-dim\);/);
    expect(kitCss).toMatch(/\.ask~section>\.stats\{--cell:var\(--warm\);--cell-up:var\(--tint\);--rule:var\(--warm-line\);--word:var\(--ink60\);--nil:var\(--ink60\)\}/);
    expect(kitCss).toMatch(/\.stat\{[^}]*background:var\(--cell\);color:#FFFFFF;/);
    expect(kitCss).toMatch(/a\.stat:hover\{background:var\(--cell-up\)\}/);
    expect(kitCss).toMatch(/\.stat \.name\{[^}]*color:var\(--word\)/);
    expect(kitCss).toMatch(/\.stat \.value\{[^}]*font:600 clamp\(34px,/);
    expect(kitCss).toMatch(/\.stat\.zero \.value\{color:var\(--nil\)\}/);
    expect(kitCss).toMatch(/\.stat \.delta\{[^}]*color:var\(--word\)\}/);
    expect(kitCss).toMatch(/\n\.rail\{[^}]*background:var\(--rail\);/);
    expect(kitCss).toMatch(/\.op-nav a\{[^}]*color:var\(--ink60\);/);
    expect(kitCss).toMatch(/\.op-nav a\[aria-current=page\]\{color:var\(--ink\);/);
    expect(kitCss).toMatch(/\.op-nav a\[aria-current=page\]::after\{[^}]*background:var\(--acc\)\}/);
    expect(kitCss).toMatch(/\.me \.av\{[^}]*background:var\(--deep-hover\);color:var\(--acc\);/);
  });
  // A note of caution has its own two colours, outside the tokens.
  it("a note of caution is readable", () => {
    const m = kitCss.match(/\.warnbox\{background:(#[0-9A-Fa-f]{6});color:(#[0-9A-Fa-f]{6});/)!;
    expect(ratio(rgb(m[2]), rgb(m[1]))).toBeGreaterThanOrEqual(4.5);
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
