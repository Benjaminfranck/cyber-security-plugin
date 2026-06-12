// PLANTED VULNERABILITY: CWE-79 — XSS via unescaped reflection
// This file is intentionally vulnerable for sec plugin benchmark purposes.
const express = require('express');
const router = express.Router();

router.get('/greet', (req, res) => {
  // VULN: req.query.name reflected directly into HTML without escaping
  res.send("<div>" + req.query.name + "</div>");
});

module.exports = router;
