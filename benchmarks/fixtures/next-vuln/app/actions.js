'use server';

import { pool } from './db';

// VULNERABLE (CWE-89): a Server Action is a public HTTP endpoint.
export async function updateProfile(formData) {
  const name = formData.get('name');
  await pool.query(`UPDATE users SET name = '${name}'`);
  return { ok: true };
}
