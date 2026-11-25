# Secure Document Management System (DMS)
**CS3002 - Information Security Semester Project**

A defensible, high-assurance Document Management System built with Python/Flask demonstrating defense-in-depth principles:
- **Authentication**: Bcrypt (cost factor 12) with constant-time verification & session fixation prevention.
- **Session Security**: HttpOnly, SameSite=Strict cookies with expiration.
- **Authorization**: Discretionary Access Control (DAC) with Role-Based Access Control (RBAC).
- **Confidentiality & Integrity**: AES-256-GCM envelope encryption with SHA-512 plaintext digest baselines.
- **Auditing**: Cryptographically hash-chained audit ledger (SHA-512).

---

## Phase 1 Implementation Status: Complete
- [x] Database Schema: `User`, `Document`, `DocumentAccess`, `AuditLog`.
- [x] Secure Authentication: Registration, validation, and login.
- [x] Session Security & Middleware: `@login_required` and `@admin_required`.
- [x] Unit Testing Suite: Verified via `pytest`.

---

## Setup & Running Locally

1. **Clone the repository:**
   ```bash
   git clone <YOUR_REPO_URL>
   cd <REPO_FOLDER>
   ```

2. **Create a virtual environment & install dependencies:**
   ```bash
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # Linux/macOS:
   source venv/bin/activate

   pip install -r requirements.txt
   ```

3. **Run the Automated Tests:**
   ```bash
   pytest tests_auth.py -v
   ```

4. **Start the Application:**
   ```bash
   python app.py
   ```
   The service will start at `http://127.0.0.1:5000`.

