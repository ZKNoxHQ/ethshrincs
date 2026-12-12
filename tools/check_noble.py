"""
Cross-check with noble-post-quantum as the signer: runs the assembly of src/ZKNOX_shrincs.sol
(interpreter of tools/yulsim.py) on the files written by tools/noble_vectors.mjs.

  python3 -I tools/check_noble.py                      # noble_vectors.json, and noble_fuzz.json if present
  python3 -I tools/check_noble.py <path to shrincs-bip>  # also compares with the reference shrincs_verify

Fails on the first input where the assembly, noble and (if given) the reference disagree.
Like tools/check.py, this exercises the assembly block, not the compiled contract.
"""
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import check  # noqa: E402


def fields(case):
    return tuple(bytes.fromhex(case[k]) for k in ("pk", "msg", "ctx", "sig"))


def main():
    ref = check.load_reference(sys.argv[1]) if len(sys.argv) > 1 else None
    rng = random.Random(0xB0B)
    vec_dir = os.path.join(ROOT, "test", "vectors")

    doc = json.load(open(os.path.join(vec_dir, "noble_vectors.json")))
    print(f"noble commit {doc['noble_commit']}")
    for v in doc["vectors"]:
        pk, msg, ctx, sig = fields(v)
        ok, vm = check.sim_verify(pk, msg, ctx, sig)
        assert ok, f"{v['name']}: noble signature rejected by the assembly"
        ok2, _ = check.sim_verify(pk, msg, ctx, sig, rng)
        assert ok2, f"{v['name']}: rejected with dirty memory and unpadded calldata"
        if len(msg) == 32 and not ctx:
            calldata, offsets = check.isig_calldata(pk, msg, sig)
            ok3, _ = check.run(calldata, offsets, {"pk": 48, "message": 32, "ctx": 0, "sig": len(sig)}, rng)
            assert ok3, f"{v['name']}: rejected through the ISigVerifier calldata layout"
        if ref:
            assert ref.shrincs_verify(msg, sig, ctx, pk), f"{v['name']}: rejected by the reference"
        print(f"{v['name']:32} {v['kind']:9} {len(sig):5} bytes  {vm.sha_calls:5} sha256  accepted")
    print(f"{len(doc['vectors'])} noble signatures accepted" + (", also by the reference" if ref else ""))

    fuzz_path = os.path.join(vec_dir, "noble_fuzz.json")
    if not os.path.exists(fuzz_path):
        return
    cases = json.load(open(fuzz_path))["cases"]
    accepted = 0
    for c in cases:
        pk, msg, ctx, sig = fields(c)
        got, _ = check.sim_verify(pk, msg, ctx, sig, rng)
        assert got == c["expect"], f"{c['name']}: assembly {got}, noble {c['expect']}"
        if ref:
            expected = ref.shrincs_verify(msg, sig, ctx, pk)
            assert got == expected, f"{c['name']}: assembly {got}, reference {expected}"
        accepted += got
    print(
        f"{len(cases)} fuzz cases: assembly and noble agree"
        + (", and the reference" if ref else "")
        + f" ({accepted} accepted, {len(cases) - accepted} rejected)"
    )


if __name__ == "__main__":
    main()
