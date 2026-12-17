# Security

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/rajuversespace/canary-lab/security/advisories/new),
not in a public issue. Include what you found, how to reproduce it, and its impact.

Of most interest: any way the agent could get past the gate (reach the internet, the LAN, real
AWS, or anything on host Ollama other than `POST /v1/chat/completions`), any port published
beyond loopback, host credentials leaking into an agent container, or an agent escaping its
read-only, resource-limited container.
