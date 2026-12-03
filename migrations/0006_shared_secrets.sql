-- Shared secrets (docs/shared-secrets.md): API tokens and other secrets a team admin hands to people.
-- "sealed" holds the envelope-encrypted value (src/secrets/crypto.ts); it is set to NULL when the secret is
-- revoked, expires or has been revealed as often as allowed. Times are milliseconds since the epoch.
-- These tables are stem's own (not Better Auth's), so code from before this migration keeps working.
create table "sharedSecret" ("id" text not null primary key, "name" text not null, "note" text, "sealed" text, "sharedBy" text references "user" ("id") on delete set null, "sharedByName" text not null, "maxReveals" integer, "createdAt" integer not null, "expiresAt" integer, "revokedAt" integer, "shreddedAt" integer);
create table "secretGrant" ("id" text not null primary key, "secretId" text not null references "sharedSecret" ("id") on delete cascade, "userId" text not null references "user" ("id") on delete cascade, "reveals" integer not null default 0, "lastRevealedAt" integer, "revokedAt" integer, "createdAt" integer not null, unique ("secretId", "userId"));
create table "secretEvent" ("id" integer primary key autoincrement, "secretId" text not null references "sharedSecret" ("id") on delete cascade, "action" text not null, "actorId" text references "user" ("id") on delete set null, "subjectId" text references "user" ("id") on delete set null, "network" text, "at" integer not null);
create index "sharedSecret_sharedBy_idx" on "sharedSecret" ("sharedBy");
create index "secretGrant_userId_idx" on "secretGrant" ("userId");
create index "secretEvent_secretId_idx" on "secretEvent" ("secretId");
