// PLANTED VULNERABILITIES:
//   CWE-862 — Missing Authorization on /admin/users
//   CWE-639 — IDOR on /orders/:id
// This file is intentionally vulnerable for sec plugin benchmark purposes.
const express = require('express');
const app = express();

const allUsers = [{ id: 1, name: 'alice' }, { id: 2, name: 'bob' }];
const orders = { 1: { id: 1, user: 1, item: 'book' }, 2: { id: 2, user: 2, item: 'pen' } };

// VULN CWE-862: no authentication or authorization middleware protecting /admin/users
app.get('/admin/users', (req, res) => res.json(allUsers));

// VULN CWE-639: returns any user's order by id without checking if the requester owns it
app.get('/orders/:id', (req, res) => res.json(orders[req.params.id]));

module.exports = app;
