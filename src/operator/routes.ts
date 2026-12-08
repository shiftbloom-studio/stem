// SPDX-License-Identifier: MIT
// The operator dashboard at /operator. Every route sits behind operatorGate (src/operator/gate.ts).
// So far: a placeholder overview, and one no-op POST that shows the form protection and the flash message.
import { Hono } from "hono";
import { operatorGate, checkCsrf, csrfRejected, csrfToken, setFlash, takeFlash, type OperatorApp } from "./gate";
import { overviewPage } from "./pages";

export function operatorRoutes() {
  const op = new Hono<OperatorApp>();
  // Mutations are limited per IP like the APIs, before the gate looks up any session.
  op.use("*", async (c, next) => {
    if (c.req.method !== "GET" && c.env.API_RL && !(await c.env.API_RL.limit({ key: c.req.header("cf-connecting-ip") || "unknown" })).success) {
      return c.text("Too many requests. Wait a minute, then try again.", 429);
    }
    await next();
  });
  op.use("*", operatorGate);

  op.get("/", async (c) => {
    const o = c.get("operator");
    return c.html(overviewPage(c.env, { email: o.email, csrf: await csrfToken(c.env, o.sessionId), flash: takeFlash(c) }));
  });

  op.post("/", async (c) => {
    if (!(await checkCsrf(c))) return csrfRejected(c.env);
    setFlash(c, "ok", "The form protection passed. Nothing changed.");
    return c.redirect("/operator", 303);
  });

  return op;
}