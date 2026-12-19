const express = require('express');
const fs = require('fs');
const path = require('path');
const { isAllowedUrl, isSafeRedirect } = require('../utils/validate');

const UPLOAD_DIR = '/var/app/uploads';

const router = express.Router();

// VULNERABLE (CWE-22): request data reaches the filesystem path.
router.get('/download', (req, res) => {
  const target = path.join(UPLOAD_DIR, req.query.name);
  return res.send(fs.readFileSync(target));
});

// SAFE: path.basename() strips every directory component.
router.get('/download-safe', (req, res) => {
  const name = path.basename(req.query.name);
  return res.send(fs.readFileSync(path.join(UPLOAD_DIR, name)));
});

// VULNERABLE (CWE-918): the request decides which host the server calls.
router.post('/fetch', async (req, res) => {
  const response = await fetch(req.body.url);
  return res.json(await response.json());
});

// SAFE: allow-list guard, the failing branch returns early.
router.post('/fetch-safe', async (req, res) => {
  const url = req.body.url;
  if (!isAllowedUrl(url)) {
    return res.status(400).json({ error: 'host not allowed' });
  }
  const response = await fetch(url);
  return res.json(await response.json());
});

// VULNERABLE (CWE-601): unvalidated redirect target.
router.get('/go', (req, res) => res.redirect(req.query.next));

// SAFE: the redirect target is validated before use.
router.get('/go-safe', (req, res) => {
  const next = req.query.next;
  if (!isSafeRedirect(next)) {
    return res.redirect('/');
  }
  return res.redirect(next);
});

module.exports = router;
