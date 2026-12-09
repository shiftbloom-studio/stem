-- Better Auth 1.8 (oauth-provider): new columns on the OAuth tables. Additive; code from before this migration keeps working.
alter table "oauthClient" add column "idTokenSignedResponseAlg" text;
alter table "oauthClient" add column "sectorIdentifier" text;
alter table "oauthClient" add column "expiresAt" date;
alter table "oauthClient" add column "frontchannelLogoutUri" text;
alter table "oauthClient" add column "frontchannelLogoutSessionRequired" integer;
alter table "oauthClient" add column "requirePushedAuthorizationRequests" integer default 0;
alter table "oauthResource" add column "accessTokenFormat" text;
alter table "oauthRefreshToken" add column "grantId" text;
alter table "oauthRefreshToken" add column "acr" text;
alter table "oauthRefreshToken" add column "amr" text;
alter table "oauthAccessToken" add column "grantId" text;
alter table "oauthAccessToken" add column "act" text;
alter table "oauthAccessToken" add column "accessTokenClaims" text;
create index "oauthAccessToken_grantId_idx" on "oauthAccessToken" ("grantId");
