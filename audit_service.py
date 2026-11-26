import hashlib
from datetime import datetime, timezone
from models import db, AuditLog

class AuditLogger:
    """
    Cryptographically Chained Audit Logger:
    - Algorithm: SHA-512 (128-hex characters).
    - PrevHash links to the RecordHash of the immediate predecessor.
    - Genesis record uses '0' * 128 as the previous hash.
    - Tamper-detection: Verifies integrity of the entire chain from block 1 to N.
    """

    GENESIS_PREV_HASH = "0" * 128

    @staticmethod
    def calculate_record_hash(record_id: int, timestamp_str: str, user_id: int | None,
                              action: str, target_doc_id: str | None, ip_address: str,
                              prev_hash: str) -> str:
        """
        Computes the deterministic SHA-512 hash of an audit log entry:
        Payload = ID || Timestamp || UserID || Action || TargetDocID || IP || PrevHash
        """
        user_str = str(user_id) if user_id is not None else "SYSTEM"
        doc_str = str(target_doc_id) if target_doc_id is not None else "NONE"

        payload = f"{record_id}|{timestamp_str}|{user_str}|{action}|{doc_str}|{ip_address}|{prev_hash}"
        
        hasher = hashlib.sha512()
        hasher.update(payload.encode("utf-8"))
        return hasher.hexdigest()

    @staticmethod
    def log_event(action: str, user_id: int | None = None, target_doc_id: str | None = None,
                  ip_address: str = "127.0.0.1", details: str | None = None) -> AuditLog:
        """
        Appends a new tamper-evident audit record to the ledger:
        1. Finds the latest audit log entry to get the previous hash.
        2. Allocates new primary key ID.
        3. Generates SHA-512 hash linked to prev_hash.
        4. Writes atomically to DB.
        """
        last_log = AuditLog.query.order_by(AuditLog.id.desc()).first()
        prev_hash = last_log.record_hash if last_log else AuditLogger.GENESIS_PREV_HASH

        now_utc = datetime.now(timezone.utc)
        # Use ISO formatted timestamp with second precision for deterministic hashing
        timestamp_str = now_utc.strftime("%Y-%m-%d %H:%M:%S")

        # Create record skeleton
        new_log = AuditLog(
            timestamp=now_utc,
            user_id=user_id,
            action=action,
            target_doc_id=target_doc_id,
            ip_address=ip_address,
            details=details,
            prev_hash=prev_hash,
            record_hash="PENDING"
        )
        db.session.add(new_log)
        db.session.flush()  # Populates new_log.id without closing transaction

        # Calculate cryptographically chained SHA-512 record hash
        record_hash = AuditLogger.calculate_record_hash(
            record_id=new_log.id,
            timestamp_str=timestamp_str,
            user_id=user_id,
            action=action,
            target_doc_id=target_doc_id,
            ip_address=ip_address,
            prev_hash=prev_hash
        )
        new_log.record_hash = record_hash
        db.session.commit()

        return new_log

    @staticmethod
    def verify_chain_integrity() -> tuple[bool, str, dict | None]:
        """
        Auditing verification tool:
        Traverses the audit ledger sequentially from block 1 to N.
        Recalculates SHA-512 hashes and verifies that:
        1. PrevHash matches the prior block's RecordHash.
        2. RecordHash matches recalculation (detects modification of action, user, IP, or time).
        
        Returns: (is_valid: bool, message: str, tampered_record_info: dict or None)
        """
        records = AuditLog.query.order_by(AuditLog.id.asc()).all()

        if not records:
            return True, "Audit log is empty. Integrity verified.", None

        expected_prev_hash = AuditLogger.GENESIS_PREV_HASH

        for idx, rec in enumerate(records):
            timestamp_str = rec.timestamp.strftime("%Y-%m-%d %H:%M:%S")

            # Check 1: Chain link integrity
            if rec.prev_hash != expected_prev_hash:
                return False, f"Broken chain link at record ID {rec.id}! Expected prev_hash {expected_prev_hash[:16]}..., found {rec.prev_hash[:16]}...", rec.to_dict()

            # Check 2: Record content integrity
            recalculated_hash = AuditLogger.calculate_record_hash(
                record_id=rec.id,
                timestamp_str=timestamp_str,
                user_id=rec.user_id,
                action=rec.action,
                target_doc_id=rec.target_doc_id,
                ip_address=rec.ip_address,
                prev_hash=rec.prev_hash
            )

            if rec.record_hash != recalculated_hash:
                return False, f"Tampered record content detected at record ID {rec.id}! Recalculated hash differs from stored hash.", rec.to_dict()

            expected_prev_hash = rec.record_hash

        return True, f"Audit chain verified! All {len(records)} records are intact and tamper-free.", None

