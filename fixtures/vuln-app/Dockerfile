# PLANTED VULNERABILITY: CWE-16 — Insecure Container Configuration
# This file is intentionally vulnerable for sec plugin benchmark purposes.

# VULN: using :latest tag makes builds non-reproducible and may pull vulnerable images
FROM node:latest

WORKDIR /app

COPY package*.json ./
RUN npm install

COPY . .

EXPOSE 3000

# VULN: running as root — no USER directive to switch to a non-root user
USER root

CMD ["node", "config.js"]
