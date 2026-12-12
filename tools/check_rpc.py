"""
Replays the vectors on the compiled contract, through the JSON-RPC interface of a local node.

  forge build
  anvil --silent &
  python3 -I tools/check_rpc.py http://127.0.0.1:8545                      # vectors, noble fuzz set
  python3 -I tools/check_rpc.py http://127.0.0.1:8545 <path to shrincs-bip>  # + inputs modified from the
                                                                            #   reference vectors

The runtime bytecode of out/ZKNOX_shrincs.sol/ZKNOX_shrincs.json is installed with anvil_setCode and
called with eth_call. Each input is sent twice: with the canonical ABI encoding, and with random
bytes as padding and between the arguments. Fails on the first verdict that differs from the
expected one (noble's `verify` for the noble sets, the reference `shrincs_verify` otherwise).
"""
import http.client
import json
import os
import random
import sys
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import check  # noqa: E402

ADDRESS = "0x00000000000000000000000000000000005a1c05"
SEL_SHRINCS_VERIFY = bytes.fromhex("5d23fb2f")  # shrincsVerify(bytes,bytes,bytes,bytes)
SEL_VERIFY = bytes.fromhex("024ad318")  # verify(bytes,bytes32,bytes)
TRUE = (1).to_bytes(32, "big")
FALSE = bytes(32)


class Node:
    def __init__(self, url):
        u = urlparse(url)
        self.conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=120)
        self.path = u.path or "/"
        self.n = 0

    def rpc(self, method, params):
        self.n += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        self.conn.request("POST", self.path, body, {"Content-Type": "application/json"})
        out = json.loads(self.conn.getresponse().read())
        if "error" in out:
            raise RuntimeError(f"{method}: {out['error']}")
        return out["result"]

    def call(self, data, gas=None):
        tx = {"to": ADDRESS, "data": "0x" + data.hex()}
        if gas is not None:
            tx["gas"] = hex(gas)
        return bytes.fromhex(self.rpc("eth_call", [tx, "latest"])[2:])


def shrincs_verify(node, pk, msg, ctx, sig, rng=None):
    calldata, _ = check.abi_calldata(pk, msg, ctx, sig, rng)
    out = node.call(SEL_SHRINCS_VERIFY + calldata[4:])
    assert out in (TRUE, FALSE), out.hex()
    return out == TRUE


def isig_verify(node, pk, digest, sig):
    calldata, _ = check.isig_calldata(pk, digest, sig)
    out = node.call(SEL_VERIFY + calldata[4:])
    assert out[4:] == bytes(28) and out[:4] in (SEL_VERIFY, b"\xff" * 4), out.hex()
    return out[:4] == SEL_VERIFY


def both(node, pk, msg, ctx, sig, rng):
    a = shrincs_verify(node, pk, msg, ctx, sig)
    b = shrincs_verify(node, pk, msg, ctx, sig, rng)
    assert a == b, "the verdict depends on the ABI padding"
    return a


def gas_sweep(node, pk, msg, ctx, sig, expected, step=37):
    """
    Calls with every gas limit from the intrinsic cost up to the full cost, by `step`. A call that
    runs out of gas must fail: whenever it returns, the verdict must be the expected one.
    """
    calldata, _ = check.abi_calldata(pk, msg, ctx, sig)
    data = SEL_SHRINCS_VERIFY + calldata[4:]
    full = int(node.rpc("eth_estimateGas", [{"to": ADDRESS, "data": "0x" + data.hex()}]), 16)
    returned = failed = 0
    for gas in range(21000, full + 3000, step):
        try:
            out = node.call(data, gas)
        except RuntimeError:
            failed += 1
            continue
        assert (out == TRUE) == expected, f"gas {gas}: wrong verdict {out.hex()}"
        returned += 1
    return returned, failed


def fields(case):
    return tuple(bytes.fromhex(case[k]) for k in ("pk", "msg", "ctx", "sig"))


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    node = Node(sys.argv[1])
    ref = check.load_reference(sys.argv[2]) if len(sys.argv) > 2 else None
    rng = random.Random(0xC0DE)
    artifact = json.load(open(os.path.join(ROOT, "out", "ZKNOX_shrincs.sol", "ZKNOX_shrincs.json")))
    code = artifact["deployedBytecode"]["object"]
    node.rpc("anvil_setCode", [ADDRESS, code])
    print(f"runtime bytecode: {len(code) // 2 - 1} bytes, {node.rpc('web3_clientVersion', [])}")
    vec_dir = os.path.join(ROOT, "test", "vectors")

    for label, name in (("reference", "vectors.json"), ("noble", "noble_vectors.json")):
        vectors = json.load(open(os.path.join(vec_dir, name)))["vectors"]
        through_isig = 0
        for v in vectors:
            pk, msg, ctx, sig = fields(v)
            assert both(node, pk, msg, ctx, sig, rng), f"{v['name']}: valid signature rejected"
            if len(msg) == 32 and not ctx:
                assert isig_verify(node, pk, msg, sig), f"{v['name']}: rejected through verify()"
                assert not isig_verify(node, pk, msg, check.flip(sig, 800)), f"{v['name']}: flipped bit accepted"
                through_isig += 1
        print(f"{len(vectors)} {label} vectors accepted, {through_isig} of them also through verify()")

    fuzz_path = os.path.join(vec_dir, "noble_fuzz.json")
    if os.path.exists(fuzz_path):
        cases = json.load(open(fuzz_path))["cases"]
        accepted = 0
        for c in cases:
            got = both(node, *fields(c), rng)
            assert got == c["expect"], f"{c['name']}: contract {got}, noble {c['expect']}"
            accepted += got
        print(f"{len(cases)} noble fuzz cases: same verdict as noble ({accepted} accepted, {len(cases) - accepted} rejected)")

    # gas starvation: a valid stateful signature, then the same with the last sibling modified
    v = json.load(open(os.path.join(vec_dir, "vectors.json")))["vectors"][0]
    pk, msg, ctx, sig = fields(v)
    for label, s, expected in (("valid", sig, True), ("modified", check.flip(sig, 8 * len(sig) - 1), False)):
        returned, failed = gas_sweep(node, pk, msg, ctx, s, expected)
        print(f"gas sweep, {label} signature: {failed} calls out of gas, {returned} returned {expected}, no other verdict")

    if ref:
        vectors = json.load(open(os.path.join(vec_dir, "vectors.json")))["vectors"]
        checked = accepted = 0
        for v in vectors:
            for label, pk, msg, ctx, sig in check.mutations(*fields(v), rng):
                expected = ref.shrincs_verify(msg, sig, ctx, pk)
                got = both(node, pk, msg, ctx, sig, rng)
                assert got == expected, f"{v['name']} / {label}: contract {got}, reference {expected}"
                checked += 1
                accepted += got
        print(f"{checked} inputs modified from the reference vectors: same verdict as the reference ({accepted} accepted)")


if __name__ == "__main__":
    main()
