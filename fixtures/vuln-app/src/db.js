// PLANTED VULNERABILITY: CWE-89 — SQL Injection via string concatenation
// This file is intentionally vulnerable for sec plugin benchmark purposes.
const db = require('./db-client');

function getUser(req, res) {
  // VULN: user-supplied req.params.id concatenated directly into SQL query string
  const query = "SELECT * FROM users WHERE id = " + req.params.id;
  db.query(query, (err, rows) => {
    if (err) return res.status(500).json({ error: 'db error' });
    res.json(rows);
  });
}

module.exports = { getUser };
