const express = require('express');
const { pool } = require('../db');
const { Order } = require('../models');

const router = express.Router();

router.get('/', async (req, res) => {
  const result = await pool.query('SELECT * FROM orders');
  return res.json(result.rows);
});

router.delete('/:id', async (req, res) => {
  await pool.query('DELETE FROM orders WHERE id = $1', [req.params.id]);
  return res.status(204).send();
});

// IDOR risk (CWE-639): looked up by id, nothing scopes it to the caller.
router.get('/mine/:id', async (req, res) => {
  const order = await Order.findById(req.params.id);
  return res.json(order);
});

// SAFE: the query is scoped to the authenticated user.
router.get('/scoped/:id', async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });
  return res.json(order);
});

module.exports = router;
