// PLANTED VULNERABILITY: CWE-798 — Hardcoded Credentials
// This file is intentionally vulnerable for sec plugin benchmark purposes.
// The key below is the well-known AWS example key (safe to commit in test fixtures).

const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

const DB_HOST = process.env.DB_HOST || 'localhost';
const DB_PORT = process.env.DB_PORT || 5432;

module.exports = { AWS_KEY, AWS_SECRET, DB_HOST, DB_PORT };
