-- Feature flags per app (/operator/flags): one on/off value per app and key, read by the app through the AppGateway.
-- A stem table of its own (not Better Auth's), so code from before this migration keeps working.
-- No person in a row: who changed a flag is in the audit log. Times are milliseconds since the epoch.
create table "appFlag" ("app" text not null, "key" text not null, "enabled" integer not null, "description" text not null default '', "createdAt" integer not null, "updatedAt" integer not null, primary key ("app", "key"));
