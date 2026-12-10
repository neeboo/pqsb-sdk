"""Run upstream's script model over a spend this repo signed.  Exit 0 only when it accepts.

    git clone https://github.com/EspressoSystems/PQSB
    python3 tools/upstream-verify.py /tmp/roundtrip64.json      # run from PQSB/pqai-btc-everything/implementation-app

Nothing here is ours: the script, the stack model and the signature checks are the upstream implementation, so an
"accepted" is the only evidence that our signer agrees with the rule.
"""
import json, sys
from qsb2 import model, tx as qtx

data = json.load(open(sys.argv[1]))
raw = bytes.fromhex(data['spend'])
tx = qtx.parse_tx(raw)
script = bytes.fromhex(data['lock']['script'])
witness = list(tx.inputs[0].witness)
assert witness[-1] == script, 'the last witness item is the script'
good, why, peak = model.run(script, witness[:-1], tx, 0, data['amount'], legacy=False)
print(f"upstream model: accepted={good} reason={why!r} peak stack={peak}")
sys.exit(0 if good else 1)
