// PLANTED VULNERABILITY: CWE-200 — Sensitive Information Exposure via logging
// This file is intentionally vulnerable for sec plugin benchmark purposes.
function logRequest(req) {
  // VULN CWE-200: password from request body logged to console (appears in log files)
  console.log("user password:", req.body.password);
  console.log("request method:", req.method, "path:", req.path);
}

module.exports = { logRequest };
