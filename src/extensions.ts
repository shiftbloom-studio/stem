// SPDX-License-Identifier: MIT
// The one place where code outside the identity provider is wired into it.
//
// stem's own code (everything outside src/suite/) never imports from src/suite/. What the suite adds to the sign-in
// service comes in here instead: src/index.ts hands it over once with extend(), and the places that used to call suite
// code directly ask this file. test/boundary.test.ts keeps it that way. Without an extension every function below
// answers with nothing, so the identity provider runs the same without the suite.
import type { BetterAuthPlugin } from "better-auth";
import type { Hono } from "hono";
import type { Env } from "./env";
import type { Mail } from "./email";
import type { AccountApp } from "./dashboard/common";

export interface Extension {
  /** Better Auth plugins that run inside stem's instance. `send` queues a mail like stem's own mails. */
  plugins?(env: Env, send: (mail: Mail) => void): BetterAuthPlugin[];
  /** Its part of a person's data download, merged into the file. */
  exportData?(env: Env, userId: string): Promise<Record<string, unknown>>;
  /** True spares an unconfirmed account in the daily cleanup, because something still waits for the person. */
  keepAccount?(env: Env, userId: string): Promise<boolean>;
  /** Its part of the daily cleanup: how many rows went, per kind. */
  cleanup?(env: Env): Promise<Record<string, number>>;
  /** Warnings about its own variables, for src/config.ts. A variable's name and the rule, never a value. */
  checkEnv?(env: Env): { name: string; rule: string }[];
  /** Optional areas it adds, where the deployment has them switched on. */
  features?(env: Env): { secrets?: boolean };
  /** Its pages on the main app. Called where the app mounts them, after the middleware every page shares. */
  routes?(app: Hono<{ Bindings: Env }>): void;
  /** Its areas of the account dashboard, behind the dashboard's own sign-in check. */
  accountRoutes?(app: Hono<AccountApp>): void;
  /** An app's feature flags as key -> on/off, read through the AppGateway. */
  flags?(env: Env, app: string): Promise<Record<string, boolean>>;
}

const extensions: Extension[] = [];

/** Adds an extension. Called once per extension by the Worker's entry, before the app is built. */
export function extend(e: Extension) {
  if (!extensions.includes(e)) extensions.push(e);
}

export const extensionPlugins = (env: Env, send: (mail: Mail) => void): BetterAuthPlugin[] => extensions.flatMap((e) => e.plugins?.(env, send) ?? []);

export async function extensionExport(env: Env, userId: string): Promise<Record<string, unknown>> {
  const out: Record<string, unknown> = {};
  for (const e of extensions) Object.assign(out, await e.exportData?.(env, userId));
  return out;
}

export async function keepAccount(env: Env, userId: string): Promise<boolean> {
  for (const e of extensions) if (await e.keepAccount?.(env, userId)) return true;
  return false;
}

export async function extensionCleanup(env: Env): Promise<Record<string, number>> {
  const out: Record<string, number> = {};
  for (const e of extensions) Object.assign(out, await e.cleanup?.(env));
  return out;
}

export const extensionWarnings = (env: Env): { name: string; rule: string }[] => extensions.flatMap((e) => e.checkEnv?.(env) ?? []);

export function extensionFeatures(env: Env): { secrets: boolean } {
  return { secrets: extensions.some((e) => !!e.features?.(env).secrets) };
}

export function mountExtensions(app: Hono<{ Bindings: Env }>) {
  for (const e of extensions) e.routes?.(app);
}

export function mountAccountExtensions(app: Hono<AccountApp>) {
  for (const e of extensions) e.accountRoutes?.(app);
}

export async function appFlags(env: Env, app: string): Promise<Record<string, boolean>> {
  const out: Record<string, boolean> = {};
  for (const e of extensions) Object.assign(out, await e.flags?.(env, app));
  return out;
}
