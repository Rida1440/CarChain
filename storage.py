"""Saves the chain and the demo wallets to JSON files."""
import json
import os

from blockchain import Blockchain, make_record
from crypto_utils import generate_keypair

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
CHAIN_FILE = os.path.join(DATA_DIR, "chain.json")
KEYS_FILE = os.path.join(DATA_DIR, "demo_keys.json")

DEFAULT_PARTICIPANTS = [
    ("Ontario DMV", "DMV"),
    ("QuickLube Garage", "MECHANIC"),
    ("SafeDrive Insurance", "INSURER"),
    ("AutoHub Dealership", "DEALER"),
]


def load_or_create():
    """Return (blockchain, wallets). wallets maps public key -> {name, role, private}.

    DEMO ONLY: in a real system each participant keeps their own private key.
    """
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.exists(CHAIN_FILE) and os.path.exists(KEYS_FILE):
        with open(CHAIN_FILE) as f:
            bc = Blockchain.from_dict(json.load(f))
        with open(KEYS_FILE) as f:
            wallets = json.load(f)
        return bc, wallets
    return fresh()


def fresh():
    bc = Blockchain(difficulty=3)
    wallets = {}
    for name, role in DEFAULT_PARTICIPANTS:
        priv, pub = generate_keypair()
        bc.register_participant(pub, name, role)
        wallets[pub] = {"name": name, "role": role, "private": priv}
    save(bc, wallets)
    return bc, wallets


def save(bc, wallets):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(CHAIN_FILE, "w") as f:
        json.dump(bc.to_dict(), f, indent=2)
    with open(KEYS_FILE, "w") as f:
        json.dump(wallets, f, indent=2)


def wallet_for(wallets, role):
    for pub, w in wallets.items():
        if w["role"] == role:
            return pub, w["private"]
    raise KeyError(role)


def load_demo_data(bc, wallets):
    """Adds a sample vehicle history (two mined blocks)."""
    vin = "1HGCM82633A004352"
    dmv = wallet_for(wallets, "DMV")
    mech = wallet_for(wallets, "MECHANIC")
    ins = wallet_for(wallets, "INSURER")
    dealer = wallet_for(wallets, "DEALER")
    steps = [
        (dmv, "REGISTRATION", {"owner": "Alex Morgan", "make": "Honda", "model": "Accord", "year": 2018, "odometer_km": 0, "registration_kind": "NEW_BUY"}),
        (mech, "SERVICE", {"description": "Oil change and tire rotation", "odometer_km": 15200}),
        (mech, "ODOMETER", {"description": "Annual inspection", "odometer_km": 31050}),
    ]
    for (pub, priv), rtype, data in steps:
        bc.add_record(make_record(priv, pub, vin, rtype, data))
    bc.mine_pending()
    steps = [
        (ins, "ACCIDENT", {"description": "Rear bumper collision, repaired", "odometer_km": 44800}),
        (dealer, "OWNERSHIP_TRANSFER", {"new_owner": "Sam Patel", "odometer_km": 45100}),
    ]
    for (pub, priv), rtype, data in steps:
        bc.add_record(make_record(priv, pub, vin, rtype, data))
    bc.mine_pending()
    save(bc, wallets)
