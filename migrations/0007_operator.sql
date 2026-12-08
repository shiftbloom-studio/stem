-- Operator dashboard (/operator): what operators did, and daily totals the overview shows after the rows behind them are gone.
-- These tables are stem's own (not Better Auth's), so code from before this migration keeps working.
-- No IP addresses and no email addresses: actors and targets are ids. Times are milliseconds since the epoch.
-- The daily cleanup deletes audit rows after 180 days (AUDIT_DAYS in src/cleanup.ts) and daily totals after 400 days.
create table "auditLog" ("id" text not null primary key, "at" integer not null, "actor" text not null, "action" text not null, "targetType" text not null, "targetId" text not null, "summary" text not null, "requestId" text, "detail" text);
create index "auditLog_at_idx" on "auditLog" ("at");
create index "auditLog_target_idx" on "auditLog" ("targetType", "targetId");
create index "auditLog_actor_idx" on "auditLog" ("actor");
create table "dailyStat" ("day" text not null, "metric" text not null, "value" integer not null, primary key ("day", "metric"));
