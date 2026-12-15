# Security notes

This repository intentionally excludes live secrets, `.env`, database data, encrypted demo uploads, AWS SSH keys, CP-ABE master keys, and protected-key objects.

If you discover a secret accidentally committed to Git history, rotate the secret/key; deleting it only in a later commit is not sufficient.

For an Internet-facing deployment, use HTTPS and a production WSGI/reverse-proxy setup rather than exposing the Flask development server directly.
