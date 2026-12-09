-- SPDX-License-Identifier: MIT
-- Mandates the person writes first (docs/mandates.md): terms with an ID, waiting for one agent to ask for them over
-- the device authorization flow. Additive; code from before this migration keeps working.
create table "mandateDraft" ("id" text not null primary key, "userId" text not null references "user" ("id") on delete cascade, "name" text not null, "terms" text not null, "status" text not null, "assignBy" date not null, "flowCount" integer not null, "renewsId" text, "createdAt" date not null);
create index "mandateDraft_userId_idx" on "mandateDraft" ("userId");
alter table "mandateRequest" add column "draftId" text;
alter table "mandateRequest" add column "pendingFor" text;
alter table "mandateRequest" add column "deviceCodeHash" text;
alter table "mandateRequest" add column "country" text;
alter table "mandateRequest" add column "lastPolledAt" date;
create index "mandateRequest_draftId_idx" on "mandateRequest" ("draftId");
-- One pending request per mandate: the slot is the draft id while the person hasn't answered, null after.
create unique index "mandateRequest_pendingFor_uidx" on "mandateRequest" ("pendingFor");
create unique index "mandateRequest_deviceCodeHash_uidx" on "mandateRequest" ("deviceCodeHash");
alter table "mandate" add column "name" text;
alter table "mandate" add column "agentJwk" text;
alter table "mandate" add column "budget" text;
alter table "mandate" add column "assignedAt" date;
alter table "mandate" add column "assignCountry" text;
alter table "mandate" add column "renewsId" text;
