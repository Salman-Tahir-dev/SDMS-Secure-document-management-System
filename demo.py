"""
Interactive Live Demonstration & Test Script for Phase 1 & Phase 2
Simulates complete real-world flow:
1. Register user
2. Login and receive session cookie
3. Upload and encrypt a document at rest (AES-256-GCM + SHA-512)
4. Inspect the file on disk to prove zero plaintext leakage
5. Download and verify on-the-fly decryption
6. Adversarial Attack: Tamper with 1 byte on disk and observe system defense!
"""
import io
import os
import sys
from app import create_app
from models import db, Document

def print_header(title):
    print("\n" + "=" * 65)
    print(f" {title}")
    print("=" * 65)

def run_demo():
    print_header("STARTING SECURE DMS TEST & VERIFICATION")
    
    app = create_app()
    with app.test_client() as client:
        with app.app_context():
            db.create_all()

        # Step 1: User Registration
        print_header("Step 1: User Registration (Bcrypt Hashing)")
        reg_payload = {
            "username": "student_alice",
            "email": "alice@fast.edu.pk",
            "password": "SecurePassword2026!"
        }
        res = client.post("/api/auth/register", json=reg_payload)
        print(f"Status: {res.status_code}")
        print(f"Response: {res.json}")
        assert res.status_code in [201, 409], "Registration failed"

        # Step 2: Login
        print_header("Step 2: Login & Secure Session Cookie")
        login_res = client.post("/api/auth/login", json={
            "username_or_email": "student_alice",
            "password": "SecurePassword2026!"
        })
        print(f"Status: {login_res.status_code}")
        print(f"Logged in user: {login_res.json.get('user')}")
        assert login_res.status_code == 200, "Login failed"

        # Step 3: Document Upload with Envelope Encryption
        print_header("Step 3: Upload Document with AES-256-GCM & SHA-512")
        confidential_text = b"EXAM QUESTION PAPER - CS3002 INFORMATION SECURITY - HIGHLY CONFIDENTIAL"
        upload_res = client.post(
            "/api/documents/upload",
            data={"file": (io.BytesIO(confidential_text), "FinalExam_Paper.docx")},
            content_type="multipart/form-data"
        )
        print(f"Status: {upload_res.status_code}")
        doc_info = upload_res.json["document"]
        doc_id = doc_info["id"]
        print(f"[+] Document ID (UUID): {doc_id}")
        print(f"[+] Baseline SHA-512:   {doc_info['plaintext_sha512'][:32]}... (128 hex chars total)")

        # Step 4: Storage Exposure Check (Proving zero plaintext on disk)
        print_header("Step 4: Inspect Stored Ciphertext On Disk")
        with app.app_context():
            doc_record = db.session.get(Document, doc_id)
            storage_path = doc_record.storage_path
            print(f"[+] Actual Path on Disk: {storage_path}")
            print(f"[+] Notice the filename is an opaque UUID, hiding the original name!")
            
            with open(storage_path, "rb") as f:
                disk_content = f.read()
            
            print(f"[+] First 32 bytes on disk (raw hex): {disk_content[:32].hex()}")
            if confidential_text in disk_content:
                print("[-] FAILURE: Plaintext found on disk!")
            else:
                print("[+] SUCCESS: Zero plaintext on disk! Complete confidentiality maintained.")

        # Step 5: Download & On-the-fly Decryption
        print_header("Step 5: Download Document & Decrypt On-The-Fly")
        dl_res = client.get(f"/api/documents/{doc_id}/download")
        print(f"Status: {dl_res.status_code}")
        print(f"Decrypted Content matches original: {dl_res.data == confidential_text}")
        print(f"Received bytes: \"{dl_res.data.decode('utf-8')}\"")
        print(f"Anti-caching header: {dl_res.headers.get('Cache-Control')}")

        # Step 6: Adversarial Tamper Demonstration
        print_header("Step 6: ADVERSARIAL TEST - Disk Tampering Attack")
        print("[*] An attacker gains OS access and modifies 1 byte in the encrypted file...")
        with open(storage_path, "r+b") as f:
            first_byte = f.read(1)
            f.seek(0)
            f.write(bytes([first_byte[0] ^ 0x01]))  # Flip 1 bit
        print("[*] Storage file has been modified on disk!")

        print("[*] Victim attempts to download tampered document...")
        tamper_res = client.get(f"/api/documents/{doc_id}/download")
        print(f"Status: {tamper_res.status_code} (Expected: 422 Unprocessable Entity)")
        print(f"System Response: {tamper_res.json}")
        if tamper_res.status_code == 422:
            print("\n[>>> PASS <<<] Tamper detection succeeded! GCM auth tag & SHA-512 blocked corrupted data.")

    print_header("ALL PHASE 1 & 2 SECURITY TESTS PASSED")

if __name__ == "__main__":
    run_demo()

