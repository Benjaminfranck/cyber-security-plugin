// PLANTED VULNERABILITIES:
//   CWE-327 — Weak hash algorithm (MD5) for password storage
//   CWE-330 — Insufficient randomness (Math.random) for session token
// This file is intentionally vulnerable for sec plugin benchmark purposes.
const crypto = require('crypto');

function hashPassword(password) {
  // VULN CWE-327: MD5 is cryptographically broken and unsuitable for password hashing
  return crypto.createHash('md5').update(password).digest('hex');
}

function generateSessionToken() {
  // VULN CWE-330: Math.random is not cryptographically secure
  return Math.random().toString(36).substring(2);
}

module.exports = { hashPassword, generateSessionToken };
