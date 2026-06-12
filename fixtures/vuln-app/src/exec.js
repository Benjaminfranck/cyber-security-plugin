// PLANTED VULNERABILITY: CWE-78 — Command Injection via child_process.exec
// This file is intentionally vulnerable for sec plugin benchmark purposes.
const { exec } = require('child_process');

function pingHost(req, res) {
  // VULN: user-supplied req.query.host passed directly to shell command
  exec("ping " + req.query.host, (err, stdout, stderr) => {
    if (err) return res.status(500).json({ error: 'exec failed' });
    res.send(stdout);
  });
}

module.exports = { pingHost };
