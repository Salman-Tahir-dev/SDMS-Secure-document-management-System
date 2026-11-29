# Secure Document Management System (DMS)
**CS3002 - Information Security Semester Project**  
*National University of Computer and Emerging Sciences (FAST-NUCES), Chiniot-Faisalabad Campus*

A defensible, production-grade, and mathematically verifiable Secure Document Management System (DMS) engineered with strict defense-in-depth security principles, cryptographic envelope encryption, deterministic access control, and an append-only audit ledger.

---

## Key Security Architecture & Features

### 1. High-Assurance Authentication & Session Hardening (Phase 1)
- **Password Hashing**: Bcrypt with work factor 12 (4096 iterations), per-user cryptographically random 128-bit salts.
- **Timing Attack Mitigation**: Constant-time dummy verification (`bcrypt.checkpw`) executed on non-existent usernames to eradicate user enumeration.
- **Session Protection**:
  - `session.clear()` invoked upon successful authentication to eliminate Session Fixation.
  - Session cookies marked with `HttpOnly=True`, `SameSite='Strict'`, and bounded lifetimes.
- **Middleware Guarding**: `@login_required` and `@admin_required` decorators enforcing fail-secure RBAC checks on every protected endpoint.

### 2. Envelope Encryption & Integrity Baselines (Phase 2)
- **Envelope Encryption**:
  - Each uploaded document is encrypted with a unique, cryptographically random 256-bit Document Encryption Key (DEK).
  - The DEK is encrypted using AES-256-GCM under an environment-guarded Master Key Encryption Key (KEK).
  - The ciphertext is produced via AES-256-GCM with a fresh 96-bit Initialization Vector (IV) and a 128-bit authentication tag.
- **Tamper Detection**:
  - A pre-encryption SHA-512 cryptographic digest is computed on the plaintext and sealed in the database.
  - Upon retrieval, the document is decrypted and its SHA-512 digest is re-computed and compared against the baseline. Any bit-flip triggers `TamperDetectedException` and halts delivery.
- **Storage Sanitization**: Files are saved with opaque random UUIDv4 names (`<uuid>.enc`), preventing original filename disclosure or directory traversal.
- **Decryption Streaming**: Documents are decrypted purely in volatile memory and streamed to authorized users with `Cache-Control: no-store, no-cache, must-revalidate`.

### 3. Discretionary Access Control (DAC) & Instant Revocation (Phase 3)
- **Granular Permissions**: Multi-select capabilities (`VIEW`, `DOWNLOAD`, `EDITOR`) plus `OWNER` primacy. `VIEW`-only users can open documents in the read-only in-app viewer (including `.docx`, text, image, and PDF previews) without being able to download or replace them.
- **Time-Bound Sharing**: Optional expiry timestamps (`expires_at`) enforced server-side on every request.
- **Owner Primacy**: Only the document creator/owner can grant or revoke access.
- **Deterministic 0ms Revocation**: Access rights are evaluated against the database on **every single request**. When an owner revokes access (`revoked=True`), cached tokens or stale sessions cannot bypass enforcement. The unauthorized party is blocked immediately.

### 4. Cryptographic Append-Only Audit Ledger (Phase 4)
- **Hash-Chained Integrity**: Every sensitive action (`REGISTER`, `LOGIN`, `UPLOAD`, `READ`, `SHARE`, `REVOKE`, `TAMPER_DETECTED`) appends an immutable block to the ledger.
- **SHA-512 Chaining**: Each block binds `action`, `actor_id`, `document_id`, `timestamp`, and `previous_hash` via SHA-512:
  $$\text{current\_hash} = \text{SHA-512}(\text{id} \parallel \text{action} \parallel \text{actor} \parallel \text{doc} \parallel \text{prev\_hash} \parallel \text{timestamp})$$
- **Verification Engine**: Built-in verification routine traverses the full ledger to detect any row modification, deletion, or insertion.

### 5. Automated Adversarial Defense Testing (Phase 5)
Automated verification suite validating defenses against 7 mandatory attack scenarios:
1. **Scenario 1 (Unauthorized Access)**: Unauthenticated visitor blocked with 401 Unauthorized.
2. **Scenario 2 (IDOR / Identifier Manipulation)**: User B manipulating Document ID to access User A's file blocked with 403 Forbidden.
3. **Scenario 3 (Storage Exposure / Physical Breach)**: Reading raw `.enc` file directly from disk yields only unreadable ciphertext and random bytes.
4. **Scenario 4 (Document Modification / Ciphertext Tampering)**: Corrupting 1 byte in the `.enc` file causes GCM authentication failure / SHA-512 mismatch, raising 409 Conflict.
5. **Scenario 5 (Privilege Misuse)**: `VIEWER` attempting download/export or unauthorized modification is blocked with 403 Forbidden.
6. **Scenario 6 (Instant Permission Revocation)**: Revoking access blocks subsequent read operations within 0ms.
7. **Scenario 7 (Audit Log Tampering)**: Direct SQLite manipulation of an audit record is immediately flagged as tamper/breakage by the hash verification engine.

---

## User Interface & Design System

The system includes a dark high-contrast interface designed for security operations:
- **Palette**: Midnight Obsidian (`#0B0B0C`), Deep Card Surface (`#151515`), Pure White typography (`#FFFFFF`), and High-Visibility Lime Accent (`#C6F432`).
- **Typography**: Editorial serif headings (`DM Serif Display`) paired with clean technical sans-serif (`Inter`).
- **Atmosphere**: Hardware-accelerated HTML5 canvas ambient particle engine.
- **Interactive Security Trace**: Live 5-step visual security pipeline illustrating:
  1. Client Payload Sanitization
  2. SHA-512 Integrity Baseline Sealing
  3. AES-256 DEK Generation & KEK Wrapping
  4. AES-256-GCM Ciphertext Storage
  5. SHA-512 Hash-Chained Audit Ledger Log

---

## Project Structure

```
├── app.py                       # Application entry point & Flask setup
├── config.py                    # Environment configuration & security parameters
├── models.py                    # SQLAlchemy database schema (User, Document, DocumentAccess, AuditLog)
├── crypto_engine.py             # AES-256-GCM AEAD envelope engine & SHA-512 digest baselines
├── auth_routes.py               # Authentication API endpoints (Register, Login, Logout, Session)
├── auth_middleware.py           # @login_required & @admin_required security decorators
├── document_routes.py           # Secure upload, retrieval, and streaming endpoints
├── sharing_routes.py            # Granular DAC sharing and instant revocation endpoints
├── audit_service.py             # SHA-512 append-only hash-chained ledger engine
├── audit_routes.py              # Audit log inspection and verification API
├── demo.py                      # Interactive end-to-end command-line demonstration
├── pytest.ini                   # Pytest configuration
├── requirements.txt             # Project dependencies
├── static/
│   ├── css/style.css            # Dark high-contrast styling & responsive layout
│   └── js/app.js                # Frontend API client, dashboard UI, and canvas particle system
├── templates/
│   └── index.html               # Unified single-page web interface
└── tests_*.py                   # Complete suite of 11 automated security tests
    ├── tests_auth.py
    ├── tests_crypto.py
    ├── tests_sharing.py
    ├── tests_audit.py
    └── tests_adversarial.py
```

---

## Setup & Execution Instructions

### 1. Prerequisites
- Python 3.10+ (tested on Python 3.12)
- Git

### 2. Environment Setup
```bash
# Clone the repository
git clone https://github.com/Salman-Tahir-dev/SDMS-Secure-document-management-System.git
cd SDMS-Secure-document-management-System

# Create and activate virtual environment
python -m venv venv

# Windows (PowerShell):
venv\Scripts\Activate.ps1

# Linux / macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 3. Run Automated Security Tests
Run all 11 unit and adversarial test suites:
```bash
pytest -v
```
All 11 tests will execute and pass, verifying cryptographic envelope integrity, instantaneous DAC revocation, and audit chain verification.

### 4. Run the Web Application
```bash
python app.py
```
Open your browser and navigate to `http://127.0.0.1:5000`.

### 5. Run the Interactive CLI Demo
```bash
python demo.py
```

---

## API Reference

| Endpoint | Method | Role | Description |
|---|---|---|---|
| `/api/auth/register` | `POST` | Public | Register new user with Bcrypt-12 hashed password |
| `/api/auth/login` | `POST` | Public | Authenticate user, regenerate session ID |
| `/api/auth/logout` | `POST` | User | Clear session and invalidate cookie |
| `/api/auth/me` | `GET` | User | Return current authenticated user profile |
| `/api/documents/upload` | `POST` | User | Upload document with AES-256-GCM envelope encryption |
| `/api/documents/my-vault` | `GET` | User | List all documents owned by the current user |
| `/api/documents/shared-with-me` | `GET` | User | List documents shared with the current user |
| `/api/documents/<id>/view` | `GET` | View / Owner | Render decrypted document inline (HTML/preview, no download) |
| `/api/documents/<id>/download` | `GET` | Download / Owner | Stream decrypted document as attachment with tamper check |
| `/api/documents/<id>/replace` | `POST` / `PUT` | Editor / Owner | Replace document content and re-encrypt with fresh DEK |
| `/api/documents/<id>` | `DELETE` | Owner | Delete document and purge encrypted ciphertext from disk |
| `/api/documents/<id>/share` | `POST` | Owner | Grant granular DAC permissions (`VIEW`, `DOWNLOAD`, `EDITOR`) + optional expiry |
| `/api/documents/<id>/revoke` | `POST` | Owner | Instantly revoke access (`revoked=True`) |
| `/api/documents/<id>/permissions` | `GET` | Owner | List current access permissions for document |
| `/api/audit/logs` | `GET` | Admin | Retrieve SHA-512 append-only audit trail |
| `/api/audit/verify-integrity` | `GET` | Admin | Verify cryptographic integrity of full hash chain |
