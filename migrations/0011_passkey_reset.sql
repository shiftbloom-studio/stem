-- Passkey resets (/recover-me, src/recovery): a person who lost every passkey asks, an operator decides, and the person
-- gets one short window to change passkeys after an email-code sign-in.
-- A stem table of its own (not Better Auth's), so code from before this migration keeps working.
-- Times are milliseconds since the epoch. "expiresAt" is when the current status ends: a pending request lapses, an
-- approval runs out, a started window closes, and for everything else it is the moment the request ended.
-- "tries" counts the reset codes entered for an approval. The code itself isn't stored.
-- The daily cleanup deletes requests 30 days after they ended (RESET_DAYS in src/cleanup.ts).
create table "passkeyReset" ("id" text not null primary key, "userId" text not null references "user" ("id") on delete cascade, "reason" text not null, "status" text not null, "createdAt" integer not null, "expiresAt" integer not null, "decidedBy" text, "decidedAt" integer, "sessionId" text, "tries" integer not null default 0);
create index "passkeyReset_userId_idx" on "passkeyReset" ("userId");
-- One open request per account.
create unique index "passkeyReset_open_idx" on "passkeyReset" ("userId") where "status" in ('pending', 'approved');
