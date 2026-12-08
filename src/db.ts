// SPDX-License-Identifier: MIT
// Raw SQL on D1, and on node:sqlite in tests, for tables outside Better Auth's schema.

export type Db = D1Database | { prepare(q: string): { all(...p: unknown[]): unknown[] } };

export async function query<T>(db: Db, q: string, ...params: (string | number | null)[]): Promise<T[]> {
  if ("batch" in db) return (await (db as D1Database).prepare(q).bind(...params).all<T>()).results;
  return (db as { prepare(q: string): { all(...p: unknown[]): unknown[] } }).prepare(q).all(...params) as T[];
}
