// PLANTED VULNERABILITY: CWE-798 — Hardcoded Credentials
// This file is intentionally vulnerable for sec plugin benchmark purposes.
// NOTE: do NOT use the canonical "AKIAIOSFODNN7EXAMPLE" key — gitleaks allowlists
// the documented AWS example key by design, so it would not be flagged. This is a
// realistic-shaped but entirely fake key (random 16 uppercase/digits after AKIA).
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

const DB_HOST = process.env.DB_HOST || 'localhost';
const DB_PORT = process.env.DB_PORT || 5432;

module.exports = { AWS_KEY, AWS_SECRET, DB_HOST, DB_PORT };
