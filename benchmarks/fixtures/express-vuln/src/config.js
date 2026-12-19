// VULNERABLE (CWE-798): credentials committed to source control.
const JWT_SECRET = 'f3a9d2c7b1e8456fa90c3d7e2b8a4f16';
const AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE';

// SAFE: read from the environment.
const DB_PASSWORD = process.env.DB_PASSWORD;

module.exports = { JWT_SECRET, AWS_ACCESS_KEY_ID, DB_PASSWORD };
