// PLANTED NON-VULNERABILITIES — these MUST NOT be flagged by the scanner.
// This file is intentionally safe for sec plugin benchmark purposes.
const db = require('./db-client');

// SAFE: parameterized query — user input never touches SQL string structure
function getUserSafe(req, res) {
  db.query("SELECT * FROM users WHERE id = ?", [req.params.id], (err, rows) => {
    if (err) return res.status(500).json({ error: 'db error' });
    res.json(rows);
  });
}

// SAFE: React JSX uses {name} interpolation — framework auto-escapes output
function WelcomeBanner({ name }) {
  // In a real React app this renders as text node, not raw HTML
  return `<div class="banner">Welcome, ${name}</div>`;
}

// SAFE: client-side role check with a matching server-side authorization check
function isAdmin(req) {
  // Client hint — not relied upon alone
  const clientClaim = req.headers['x-role'] === 'admin';
  // Server-side ground truth — must match
  const serverRole = req.session && req.session.user && req.session.user.role;
  return clientClaim && serverRole === 'admin';
}

function adminAction(req, res) {
  if (!isAdmin(req)) return res.status(403).json({ error: 'forbidden' });
  res.json({ ok: true });
}

// SAFE: logs a non-PII, non-sensitive message
function logRequestReceived(req) {
  console.log("request received");
}

module.exports = { getUserSafe, WelcomeBanner, isAdmin, adminAction, logRequestReceived };
