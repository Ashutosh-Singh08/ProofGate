const { Pool } = require('pg');

const pool = new Pool();

/** Thin wrapper so taint has to travel through one more function. */
async function query(sql, params) {
  return pool.query(sql, params);
}

module.exports = { pool, query };
