export async function auth() {
  // Pretend this reads a session cookie.
  return { user: { id: 1, role: 'user' } };
}
