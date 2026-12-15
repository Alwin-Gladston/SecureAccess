# CP-ABE Service

This directory contains the CP-ABE key-protection service used by SecureAccess.

## Cryptographic design

- Scheme: BSW07 Ciphertext-Policy Attribute-Based Encryption
- Pairing group: BN254
- File encryption: performed by the main application with AES-256-GCM
- CP-ABE protects a random secret under a policy; a SHA-256-derived wrapping key then protects the 256-bit AES file key with AES-GCM.
- User attributes include normalized role and department attributes plus cumulative authorization-level attributes (`LEVEL1` through the user's level).

## Runtime dependencies

Ubuntu/Linux is recommended. Install the native build dependencies for Charm/PBC/GMP, create a Python virtual environment, and install Flask, cryptography, pyparsing, and Charm-Crypto Framework 0.63.

Charm-Crypto is not pinned as a normal PyPI dependency because its installation commonly requires a source build and native pairing libraries. Use the Charm project documentation appropriate to your Linux distribution.

## Storage and secrets

On first start the service creates `cpabe_storage/authority/` and generates a CP-ABE public/master authority key pair if none exists. It also creates `cpabe_storage/protected_keys/` for protected key objects.

**Never commit `cpabe_storage/`, `master_key.bin`, or protected-key objects to Git.** Back up authority material securely if you use this beyond a disposable demo environment.

## Start

```bash
python cpabe_service.py
```

By default the service binds to `127.0.0.1:5050` with Flask debug mode disabled. The main SecureAccess application should communicate with it locally using `CPABE_SERVICE_URL=http://127.0.0.1:5050`.

Health check:

```bash
curl http://127.0.0.1:5050/health
```
