const express = require('express');
const { exec, spawn } = require('child_process');

const router = express.Router();

// VULNERABLE (CWE-78): shell metacharacters in req.body.host are interpreted.
router.post('/ping', (req, res) => {
  exec(`ping -c 1 ${req.body.host}`, (error, stdout) => {
    if (error) return res.status(500).send('ping failed');
    return res.send(stdout);
  });
});

// SAFE: spawn without shell: true passes arguments as an array.
router.post('/ping-safe', (req, res) => {
  const child = spawn('ping', ['-c', '1', req.body.host]);
  child.stdout.on('data', (chunk) => res.write(chunk));
  child.on('close', () => res.end());
});

module.exports = router;
