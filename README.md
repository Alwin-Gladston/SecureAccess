# Secure Attribute-Based Access Control System with Chatbot Interface

**SecureAccess** is a major-project prototype for protecting sensitive resources with hybrid encryption, cryptographic attribute-based access control, security monitoring, and a resource-assistance chatbot.

## Core design

- **AES-256-GCM** encrypts uploaded file content and provides integrity protection.
- **CP-ABE (BSW07)** protects the random AES key under a policy built from required **role**, **department**, and **minimum authorization level**.
- **Flask + MySQL** provide authentication, workflows, metadata, and persistent audit events.
- Three system account types separate duties: **Administrator**, **Security Operator**, and **User**.
- The chatbot helps normal users discover resources but does not bypass cryptographic authorization.

## Main features

### Administrator
- Manage users and security attributes.
- Activate/deactivate accounts.
- Upload and delete protected resources.
- Define role, department, and minimum authorization-level requirements.
- Review the resource/access subset of audit events.

### Security Operator
- Read-only monitoring role.
- View authentication events, administrative changes, resource access attempts, chatbot activity, and security failures.
- Cannot change attributes, upload/delete resources, use the chatbot, or download protected resources.

### User
- Authenticate and view/request protected resources.
- Use the resource-assistance chatbot.
- Recover a resource only when the CP-ABE attribute policy is satisfied.

## Hybrid encryption workflow

1. Administrator uploads a resource and defines its required attributes.
2. SecureAccess generates a random 256-bit AES key and 12-byte nonce.
3. AES-256-GCM encrypts the resource.
4. The AES key is sent to the CP-ABE service with a policy such as:
   ```text
   (ROLESECURITYANALYST AND DEPTCYBERSECURITY AND LEVEL3)
   ```
5. The encrypted file and protected-key metadata are retained.
6. On access, the CP-ABE service evaluates the user's attributes.
7. If the policy is satisfied, the AES key is recovered and AES-GCM decrypts the file.
8. Meaningful security actions are recorded in the audit log.

## Repository structure

```text
SecureAccess-GitHub/
├── app.py
├── config.py
├── models.py
├── requirements.txt
├── .env.example
├── .gitignore
├── SECURITY.md
├── database/
│   └── schema.sql
├── cpabe_service/
│   ├── cpabe_service.py
│   ├── requirements.txt
│   └── README.md
├── static/
├── templates/
└── uploads/
    └── .gitkeep
```

## Database setup

The public repository contains **schema only**. It intentionally excludes the original users, password hashes, audit history, resource records, and other live/demo data.

Create/import the schema with MySQL:

```bash
mysql -u root -p < database/schema.sql
```

Then create a dedicated local MySQL user and grant it access to `secure_access_db`.

## Application setup

### 1. Create a virtual environment

Windows:

```powershell
python -m venv venv
venv\Scripts\activate
```

Linux/macOS:

```bash
python3 -m venv venv
source venv/bin/activate
```

### 2. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure environment variables

Copy `.env.example` to `.env` and set your own values:

```text
SECRET_KEY=...
MYSQL_USER=...
MYSQL_PASSWORD=...
MYSQL_HOST=localhost
MYSQL_DATABASE=secure_access_db
CPABE_SERVICE_URL=http://127.0.0.1:5050
```

Never commit `.env`.

### 4. Start the CP-ABE service

A compatible BSW07/Charm-Crypto CP-ABE service must be available at `CPABE_SERVICE_URL`. The original authority's private keys are intentionally excluded from this repository. See `cpabe_service/README.md`.

### 5. Start SecureAccess

```bash
python app.py
```

By default the GitHub-safe configuration binds Flask to `127.0.0.1:5000`. Change deployment configuration deliberately when hosting remotely.

## Deployment models used in the project

- **Fully local:** Flask/MySQL on Windows with CP-ABE on Ubuntu/WSL.
- **Hybrid:** components can be separated between local and remotely accessible environments during migration/testing.
- **Fully cloud-hosted:** final demonstration deployed Flask, MySQL, and CP-ABE on an Ubuntu 24.04 AWS EC2 instance. CP-ABE remained private on localhost while the web application was externally reachable.

## Security testing performed

The project tested correct-attribute access, wrong role, wrong department, insufficient authorization level, CP-ABE outage handling, missing ciphertext, tampered ciphertext, empty uploads, uploads above 16 MB, unauthorized privileged routes, CSRF-sensitive actions, and persistence across service restarts.

## Important security note

This repository is intended as an academic prototype. Before a production Internet deployment, add HTTPS/TLS, a production WSGI server/reverse proxy, hardened secret/key management, backups, rate limiting, and a full web-security review.

## Authors

- Alwin Gladston
- Tanya Singh

Major Project, School of Computer Science, University of Petroleum & Energy Studies (UPES).
