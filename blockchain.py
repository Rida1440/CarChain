"""Core blockchain for CarChain: a used car history ledger.

Components: Block, Merkle root, proof of work, chain validation,
signed records, role based authorisation and odometer rollback detection.
"""
import re
import time
from datetime import datetime, timezone

from crypto_utils import canonical, sha256_hex, sign, verify

VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")  # 17 chars, no I, O or Q

# Which participant role may issue which kind of record
PERMISSIONS = {
    "DMV": {"REGISTRATION", "OWNERSHIP_TRANSFER"},
    "MECHANIC": {"SERVICE", "ODOMETER"},
    "INSURER": {"ACCIDENT"},
    "DEALER": {"NEW_BUY", "OWNERSHIP_TRANSFER", "LEASED"},
}
REGISTRATION_KINDS = ["NEW_BUY", "OWNERSHIP_TRANSFER", "LEASED"]
RECORD_TYPES = ["REGISTRATION", "SERVICE", "ODOMETER", "ACCIDENT", "OWNERSHIP_TRANSFER", "NEW_BUY", "LEASED"]


class ValidationError(Exception):
    pass


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def record_payload(rec: dict) -> dict:
    """The part of a record that is signed."""
    return {
        "vin": rec["vin"],
        "record_type": rec["record_type"],
        "data": rec["data"],
        "issuer": rec["issuer"],
        "timestamp": rec["timestamp"],
    }


def make_record(private_hex, public_hex, vin, record_type, data, timestamp=None):
    """Build and sign a record on behalf of an issuer."""
    rec = {
        "vin": vin.strip().upper(),
        "record_type": record_type,
        "data": data,
        "issuer": public_hex,
        "timestamp": timestamp or now_iso(),
    }
    rec["signature"] = sign(private_hex, record_payload(rec))
    return rec


def merkle_root(records) -> str:
    """Merkle root of the record hashes in a block."""
    if not records:
        return sha256_hex(b"")
    layer = [sha256_hex(canonical(r)) for r in records]
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [sha256_hex((layer[i] + layer[i + 1]).encode()) for i in range(0, len(layer), 2)]
    return layer[0]


class Block:
    def __init__(self, index, records, previous_hash, timestamp=None, nonce=0):
        self.index = index
        self.timestamp = timestamp or now_iso()
        self.records = records
        self.previous_hash = previous_hash
        self.nonce = nonce
        self.merkle_root = merkle_root(records)
        self.hash = self.compute_hash()

    def header(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "merkle_root": self.merkle_root,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
        }

    def compute_hash(self) -> str:
        return sha256_hex(canonical(self.header()))

    def mine(self, difficulty: int):
        """Proof of work: find a nonce so the hash starts with `difficulty` zeros."""
        target = "0" * difficulty
        while True:
            self.hash = self.compute_hash()
            if self.hash.startswith(target):
                return
            self.nonce += 1

    def to_dict(self):
        d = self.header()
        d.update({"records": self.records, "hash": self.hash})
        return d

    @classmethod
    def from_dict(cls, d):
        b = cls(d["index"], d["records"], d["previous_hash"], d["timestamp"], d["nonce"])
        b.merkle_root = d["merkle_root"]  # keep stored value so tampering is detectable
        b.hash = d["hash"]
        return b


class Blockchain:
    def __init__(self, difficulty=3):
        self.difficulty = difficulty
        self.participants = {}  # public key hex -> {"name", "role"}
        self.pending = []
        self.chain = [self._genesis()]

    # ---------- setup ----------
    def _genesis(self):
        b = Block(0, [], "0" * 64, timestamp="2026-01-01T00:00:00+00:00")
        b.mine(self.difficulty)
        return b

    def register_participant(self, public_hex, name, role):
        if role not in PERMISSIONS:
            raise ValidationError(f"Unknown role: {role}")
        self.participants[public_hex] = {"name": name, "role": role}

    # ---------- rules shared by add_record and is_valid ----------
    def _check_rules(self, rec, state):
        """state maps vin -> {"registered": bool, "max_odometer": int}."""
        vin, rtype = rec.get("vin", ""), rec.get("record_type")
        if not VIN_RE.match(vin):
            raise ValidationError("VIN must be 17 characters (letters and digits, no I, O or Q).")
        if rtype not in RECORD_TYPES:
            raise ValidationError(f"Unknown record type: {rtype}")
        issuer = self.participants.get(rec.get("issuer"))
        if issuer is None:
            raise ValidationError("Issuer is not a registered participant.")
        if rtype not in PERMISSIONS[issuer["role"]]:
            raise ValidationError(f"{issuer['role']} is not allowed to issue {rtype} records.")
        if not verify(rec["issuer"], record_payload(rec), rec.get("signature", "")):
            raise ValidationError("Invalid digital signature.")
        st = state.setdefault(vin, {"registered": False, "max_odometer": 0})
        if rtype == "REGISTRATION":
            if st["registered"]:
                raise ValidationError("This VIN is already registered.")
            if rec["data"].get("registration_kind") not in REGISTRATION_KINDS:
                raise ValidationError("Registration must state its kind: NEW_BUY, OWNERSHIP_TRANSFER or LEASED.")
        elif not st["registered"]:
            raise ValidationError("VIN must be registered by the DMV before other records.")
        odo = rec["data"].get("odometer_km")
        if odo is not None:
            if not isinstance(odo, int) or odo < 0:
                raise ValidationError("Odometer must be a non negative whole number.")
            if odo < st["max_odometer"]:
                raise ValidationError(
                    f"Possible odometer rollback: {odo} km is below the recorded {st['max_odometer']} km."
                )
    @staticmethod
    def _apply(rec, state):
        st = state.setdefault(rec["vin"], {"registered": False, "max_odometer": 0})
        if rec["record_type"] == "REGISTRATION":
            st["registered"] = True
        odo = rec["data"].get("odometer_km")
        if odo is not None:
            st["max_odometer"] = max(st["max_odometer"], odo)

    def _confirmed_state(self):
        state = {}
        for blk in self.chain:
            for rec in blk.records:
                self._apply(rec, state)
        return state

    # ---------- public operations ----------
    def add_record(self, rec):
        state = self._confirmed_state()
        for p in self.pending:  # pending records count too
            self._apply(p, state)
        self._check_rules(rec, state)
        self.pending.append(rec)

    def mine_pending(self):
        if not self.pending:
            raise ValidationError("No pending records to mine.")
        blk = Block(len(self.chain), list(self.pending), self.chain[-1].hash)
        blk.mine(self.difficulty)
        self.chain.append(blk)
        self.pending = []
        return blk

    def is_valid(self):
        """Re-check every block and record. Returns (ok, list_of_problems)."""
        problems = []
        state = {}
        target = "0" * self.difficulty
        for i, blk in enumerate(self.chain):
            if blk.hash != blk.compute_hash():
                problems.append(f"Block {blk.index}: stored hash does not match its contents.")
            if not blk.hash.startswith(target):
                problems.append(f"Block {blk.index}: proof of work is not satisfied.")
            if blk.merkle_root != merkle_root(blk.records):
                problems.append(f"Block {blk.index}: records do not match the Merkle root (data was changed).")
            if i > 0 and blk.previous_hash != self.chain[i - 1].hash:
                problems.append(f"Block {blk.index}: previous hash does not match block {i - 1}.")
            for rec in blk.records:
                try:
                    self._check_rules(rec, state)
                    self._apply(rec, state)
                except ValidationError as e:
                    problems.append(f"Block {blk.index}: {e}")
        return (not problems), problems

    def history(self, vin):
        vin = vin.strip().upper()
        out = []
        for blk in self.chain:
            for rec in blk.records:
                if rec["vin"] == vin:
                    row = dict(rec)
                    row["block"] = blk.index
                    row["issuer_name"] = self.participants.get(rec["issuer"], {}).get("name", "Unknown")
                    out.append(row)
        return out

    def vehicles(self):
        return sorted({r["vin"] for b in self.chain for r in b.records})

    # ---------- persistence ----------
    def to_dict(self):
        return {
            "difficulty": self.difficulty,
            "participants": self.participants,
            "pending": self.pending,
            "chain": [b.to_dict() for b in self.chain],
        }

    @classmethod
    def from_dict(cls, d):
        bc = cls.__new__(cls)
        bc.difficulty = d["difficulty"]
        bc.participants = d["participants"]
        bc.pending = d["pending"]
        bc.chain = [Block.from_dict(b) for b in d["chain"]]
        return bc
