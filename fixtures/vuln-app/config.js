// PLANTED VULNERABILITY (test fixture): CWE-798 — Hardcoded Credentials.
// These are AWS's DOCUMENTED, NON-FUNCTIONAL example credentials — recognized by
// GitHub and secret scanners as fakes (safe in a public repo), while still matching
// the hardcoded-credential detectors this fixture exercises. Not a real secret.
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

const DB_HOST = process.env.DB_HOST || 'localhost';
const DB_PORT = process.env.DB_PORT || 5432;

module.exports = { AWS_KEY, AWS_SECRET, DB_HOST, DB_PORT };
