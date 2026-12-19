const express = require('express');
const { pool } = require('../db');
const { toInt } = require('../utils/validate');

const router = express.Router();

// VULNERABLE (CWE-89): request data interpolated into SQL, route is unauthenticated.
router.get('/:id', async (req, res) => {
  const result = await pool.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
  return res.json(result.rows);
});

// SAFE: parameterised query.
router.get('/by-email/:email', async (req, res) => {
  const result = await pool.query('SELECT * FROM users WHERE email = $1', [req.params.email]);
  return res.json(result.rows);
});

// SAFE: numeric coercion through a helper in another file.
router.get('/numeric/:id', async (req, res) => {
  const id = toInt(req.params.id);
  const result = await pool.query(`SELECT * FROM users WHERE id = ${id}`);
  return res.json(result.rows);
});

module.exports = router;
