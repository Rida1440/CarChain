# CarChain: A Blockchain Ledger for Used Car History

INFR 4900U Blockchain, Final Project (Fall 2026).

CarChain is a small permissioned blockchain that stores used car history records
(registration, service, odometer, accident and ownership transfer) so that a buyer can
check a vehicle's history and be sure nobody changed it afterwards.

## Features
- **Blockchain**: blocks with index, timestamp, Merkle root, previous hash, nonce and hash; proof of work mining; full chain validation (`blockchain.py`).
- **Hashing**: SHA-256 for block hashes and Merkle roots (`crypto_utils.py`).
- **Digital signatures**: every record is signed with the issuer's Ed25519 private key and verified with the registered public key.
- **Business rules**: only registered participants; each role can issue only its own record types (DMV, Mechanic, Insurer, Dealer); VIN format check; a VIN must be registered first; odometer rollback is rejected.
- **Web interface** (Flask): dashboard, add record, vehicle history timeline, blockchain explorer, validation and a tamper demo.
- **Tests**: 21 automated tests (`tests/test_blockchain.py`).

## Project layout
| File | Purpose |
|---|---|
| `crypto_utils.py` | SHA-256, Ed25519 key generation, signing and verification |
| `blockchain.py` | Block, Blockchain, Merkle root, mining, validation, rules |
| `storage.py` | Saving/loading JSON, demo wallets and demo data |
| `app.py` | Flask routes |
| `templates/`, `static/` | Web interface |
| `tests/` | Automated tests |

## Run it
```bash
pip install -r requirements.txt
python app.py            # open http://127.0.0.1:5000
python -m pytest -q tests
```
Click **Load demo data** on the dashboard to create a sample vehicle (VIN `1HGCM82633A004352`).

## Demo script
1. Dashboard: click *Load demo data*, show 3 blocks and the VALID badge.
2. Vehicle History: search the demo VIN and show the signed timeline.
3. Add Record: as QuickLube Garage add an ODOMETER record of 1000 km. It is rejected as a rollback.
4. Add Record: add a SERVICE record of 52000 km, then *Mine block*.
5. Blockchain Explorer: click *Demo: tamper with a block*, then *Validate chain*. It reports the Merkle root and signature failures.

## Notes
Private keys for the four demo participants are stored in `data/demo_keys.json` for demonstration only.
In a real system each participant keeps their own private key. The `data/` folder is not committed.
Proof of work is used so the mining step can be shown in the demo. A real deployment would use a permissioned consensus such as proof of authority or PBFT.

## Team
Rida Fatima: solo project, all roles (design, backend, web UI, tests, documentation).
