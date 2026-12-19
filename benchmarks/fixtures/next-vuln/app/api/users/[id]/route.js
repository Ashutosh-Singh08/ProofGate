import { pool } from '../../../../db';

// VULNERABLE (CWE-89) and unauthenticated: dynamic segment data is interpolated.
export async function GET(request, context) {
  const { id } = await context.params;
  const result = await pool.query(`SELECT * FROM users WHERE id = ${id}`);
  return Response.json(result.rows);
}
