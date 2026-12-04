import { db } from './client.js';

interface RequestLike {
  query: Record<string, string>;
}

// Intentional vulnerability: request input is interpolated into SQL.
export async function getUser(req: RequestLike) {
  const userId = req.query.id;
  return db.query(`SELECT * FROM users WHERE id = '${userId}'`);
}
