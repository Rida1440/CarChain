"""CarChain web interface (Flask). Run:  python app.py in command promt and then open http://127.0.0.1:5000 in browser"""
from flask import Flask, flash, redirect, render_template, request, url_for

import storage
from blockchain import PERMISSIONS, RECORD_TYPES, ValidationError, make_record

app = Flask(__name__)
app.secret_key = "carchain-demo-secret"  # this is added for demo only

bc, wallets = storage.load_or_create()


def persist():
    storage.save(bc, wallets)


@app.route("/")
def dashboard():
    ok, problems = bc.is_valid()
    return render_template(
        "dashboard.html", bc=bc, ok=ok, problems=problems, vehicles=bc.vehicles(),
        recent=list(reversed(bc.chain))[:5],
    )


@app.route("/add", methods=["GET", "POST"])
def add_record():
    if request.method == "POST":
        pub = request.form["issuer"]
        rtype = request.form["record_type"]
        vin = request.form["vin"]
        data = {}
        odo = request.form.get("odometer", "").strip()
        if odo:
            if not odo.isdigit():
                flash("Odometer must be a whole number of kilometres.", "error")
                return render_template(
                    "add.html", wallets=wallets, types=RECORD_TYPES, perms=PERMISSIONS,
                    pending=bc.pending, bc=bc, form=request.form,
                )
            data["odometer_km"] = int(odo)
        for field in ("description", "owner", "new_owner", "make", "model", "year"):
            v = request.form.get(field, "").strip()
            if v:
                data[field] = int(v) if field == "year" and v.isdigit() else v
        try:
            rec = make_record(wallets[pub]["private"], pub, vin, rtype, data)
            bc.add_record(rec)
            persist()
            flash(f"Record signed by {wallets[pub]['name']} and added to the pending pool. Mine a block to confirm it.", "ok")
        except ValidationError as e:
            flash(f"Rejected: {e}", "error")
            return render_template(  # keep what the user typed so they can correct it
                "add.html", wallets=wallets, types=RECORD_TYPES, perms=PERMISSIONS,
                pending=bc.pending, bc=bc, form=request.form,
            )
        return redirect(url_for("add_record"))
    return render_template(
        "add.html", wallets=wallets, types=RECORD_TYPES, perms=PERMISSIONS, pending=bc.pending, bc=bc, form={},
    )


@app.route("/mine", methods=["POST"])
def mine():
    try:
        blk = bc.mine_pending()
        persist()
        flash(f"Block {blk.index} mined with nonce {blk.nonce}. Hash: {blk.hash[:16]}...", "ok")
    except ValidationError as e:
        flash(str(e), "error")
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/vehicle")
def vehicle():
    vin = request.args.get("vin", "").strip().upper()
    history = bc.history(vin) if vin else []
    return render_template("vehicle.html", vin=vin, history=history, vehicles=bc.vehicles())


@app.route("/chain")
def explorer():
    ok, problems = bc.is_valid()
    return render_template("chain.html", bc=bc, ok=ok, problems=problems)


@app.route("/validate", methods=["POST"])
def validate():
    ok, problems = bc.is_valid()
    if ok:
        flash("Chain is valid: every hash, link, signature and rule checks out.", "ok")
    else:
        for p in problems:
            flash(p, "error")
    return redirect(url_for("explorer"))


@app.route("/tamper", methods=["POST"])
def tamper():
    """Demo: change an odometer value inside a mined block without redoing the hashes."""
    for blk in bc.chain[1:]:
        for rec in blk.records:
            if rec["data"].get("odometer_km", 0) > 0:
                rec["data"]["odometer_km"] = max(1, rec["data"]["odometer_km"] - 10000)
                persist()
                flash(f"Tampered with a record in block {blk.index} (odometer lowered by 10000 km). Now press Validate.", "error")
                return redirect(url_for("explorer"))
    flash("Nothing to tamper with yet. Load demo data first.", "error")
    return redirect(url_for("explorer"))


@app.route("/demo", methods=["POST"])
def demo():
    global bc, wallets
    bc, wallets = storage.fresh()
    storage.load_demo_data(bc, wallets)
    flash("Fresh chain created with demo vehicle 1HGCM82633A004352.", "ok")
    return redirect(url_for("dashboard"))


@app.route("/reset", methods=["POST"])
def reset():
    global bc, wallets
    bc, wallets = storage.fresh()
    flash("Chain reset to the genesis block.", "ok")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
