// Runnable vulnerable fixture for /sec:dynamic validation. Zero dependencies (node:http).
import { createServer } from 'node:http';
const PORT = process.env.PORT || 4500;
const orders = { '1': { user: 'alice', total: 10 }, '2': { user: 'bob', total: 99 } };

createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  // PLANTED: no security headers; insecure cookie (no HttpOnly/Secure/SameSite)
  res.setHeader('Set-Cookie', 'sid=abc123');
  if (url.pathname === '/.env') { // PLANTED: exposed secrets file (CWE-200)
    res.writeHead(200, { 'content-type': 'text/plain' });
    return res.end('AWS_SECRET=wJalrXUtnFEMI/K7MDENG\nDB_PASSWORD=hunter2\n');
  }
  if (url.pathname.startsWith('/orders/')) { // PLANTED: IDOR (CWE-639) — no ownership check
    const id = url.pathname.split('/')[2];
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify(orders[id] ?? null));
  }
  if (url.pathname === '/search') { // PLANTED: reflected XSS (CWE-79)
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end(`<h1>Results for ${url.searchParams.get('name') ?? ''}</h1>`);
  }
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end('<h1>vuln-app</h1><a href="/search?name=x">search</a>');
}).listen(PORT, () => console.log(`vuln-app on http://localhost:${PORT}`));
