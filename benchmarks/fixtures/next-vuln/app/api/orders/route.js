import { auth } from '../../../lib/auth';
import { pool } from '../../../db';

// SAFE: inline authentication guard, parameterised query.
export async function POST(request) {
  const session = await auth();
  if (!session) {
    return Response.json({ error: 'unauthorized' }, { status: 401 });
  }

  const body = await request.json();
  await pool.query('INSERT INTO orders (item) VALUES ($1)', [body.item]);
  return Response.json({ ok: true });
}
