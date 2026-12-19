const express = require('express');
const mongoose = require('mongoose');
const { z } = require('zod');

const User = mongoose.model('User', new mongoose.Schema({ name: String, email: String }));
const nameSchema = z.string().min(1);

const router = express.Router();

// VULNERABLE (CWE-943): the whole query object is attacker controlled,
// so `?name[$ne]=` turns into an operator injection.
router.get('/', async (req, res) => {
  const users = await User.find(req.query);
  return res.json(users);
});

// SAFE: schema validation removes the possibility of an operator object.
router.get('/by-name', async (req, res) => {
  const name = nameSchema.parse(req.query.name);
  const users = await User.find({ name });
  return res.json(users);
});

module.exports = router;
