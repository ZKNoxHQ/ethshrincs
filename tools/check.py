"""
Runs the assembly of src/ZKNOX_shrincs.sol in the interpreter of tools/yulsim.py.

  python3 tools/check.py                              # test vectors only
  python3 tools/check.py <path to shrincs-bip> [n]    # + differential test against the reference

With the reference implementation, the script compares the result of the assembly with
`shrincs_verify` on mutated inputs and on n fresh signatures (default 40), and fails on the first
difference.

This checks the logic of the assembly block (offsets, addresses, memory layout). It does not
compile the contract: run `forge test` for that.
"""
import hashlib
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import yulsim  # noqa: E402

ASM = yulsim.extract_assembly(open(os.path.join(ROOT, "src", "ZKNOX_shrincs.sol")).read())


def pad32(b):
    return b + bytes(-len(b) % 32)


def abi_calldata(pk, msg, ctx, sig, rng=None):
    """
    Calldata of shrincsVerify(bytes,bytes,bytes,bytes). With rng, random bytes replace the padding
    and separate the arguments, which a calldata slice is allowed to have around it.
    """
    args = [pk, msg, ctx, sig]
    head, tails, offsets = b"", b"", {}
    base = 4 + 32 * len(args)
    for name, data in zip(("pk", "message", "ctx", "sig"), args):
        gap = rng.randbytes(rng.randrange(0, 70)) if rng else b""
        tails += gap
        head += (32 * len(args) + len(tails)).to_bytes(32, "big")
        tails += len(data).to_bytes(32, "big")
        offsets[name] = base + len(tails)
        tails += data + (rng.randbytes(-len(data) % 32) if rng else bytes(-len(data) % 32))
    return b"\xde\xad\xbe\xef" + head + tails, offsets


def isig_calldata(pk, digest, sig):
    """Calldata of verify(bytes,bytes32,bytes): the hash is read in place, the context is empty."""
    head = (0x60).to_bytes(32, "big") + digest + (0x60 + 32 + len(pad32(pk))).to_bytes(32, "big")
    tails = len(pk).to_bytes(32, "big") + pad32(pk)
    sig_at = 4 + 0x60 + len(tails) + 32
    tails += len(sig).to_bytes(32, "big") + pad32(sig)
    offsets = {"pk": 4 + 0x60 + 32, "message": 0x24, "ctx": 0, "sig": sig_at}
    return b"\xca\xfe\xba\xbe" + head + tails, offsets


def run(calldata, offsets, lengths, rng=None):
    variables = {"ok": 0}
    for name in ("pk", "message", "ctx", "sig"):
        variables[f"{name}.offset"] = offsets[name]
        variables[f"{name}.length"] = lengths[name]
    fill, free = None, 0x80
    if rng:
        fill = rng.randbytes(0x8000)
        free = 0x80 + 32 * rng.randrange(0, 40)
    out, vm = yulsim.run_assembly(ASM, calldata, variables, fill, free)
    assert out["ok"] in (0, 1)
    return bool(out["ok"]), vm


def sim_verify(pk, msg, ctx, sig, rng=None):
    calldata, offsets = abi_calldata(pk, msg, ctx, sig, rng)
    lengths = {"pk": len(pk), "message": len(msg), "ctx": len(ctx), "sig": len(sig)}
    return run(calldata, offsets, lengths, rng)


def flip(data, bit):
    out = bytearray(data)
    out[bit // 8] ^= 0x80 >> (bit % 8)
    return bytes(out)


def mutations(pk, msg, ctx, sig, rng):
    """Yields (label, pk, msg, ctx, sig) close to a valid input."""
    n = len(sig)
    stateless = sig[0] == 255
    # one flipped bit in every region of the signature
    if stateless:
        marks = [0, 1, 16, 17, 32, 17 + 224 * 9, 17 + 2239, 2257, 2257 + 559, 2257 + 560, 2257 + 703,
                 2257 + 704 * 4, 2257 + 704 * 4 + 560, n - 1]
    else:
        depth = 255 - sig[0]
        ib = (min(depth, 64) + 7) // 8
        fx = 17 + ib
        marks = [0, 1, 16, 17, fx - 1, fx, fx + 1, fx + 2, fx + 2 + 511, fx + 514, n - 16, n - 1]
    for byte in marks:
        yield f"sig byte {byte}", pk, msg, ctx, flip(sig, 8 * byte + rng.randrange(8))
    for _ in range(6):
        bit = rng.randrange(8 * n)
        yield f"sig bit {bit}", pk, msg, ctx, flip(sig, bit)
    for bit in (0, 127, 128, 255, 256, 383):
        yield f"pk bit {bit}", flip(pk, bit), msg, ctx, sig
    yield "pk roots swapped", pk[:16] + pk[32:] + pk[16:32], msg, ctx, sig
    yield "pk 47 bytes", pk[:47], msg, ctx, sig
    yield "pk 49 bytes", pk + b"\x00", msg, ctx, sig
    if msg:
        yield "msg bit", pk, flip(msg, rng.randrange(8 * len(msg))), ctx, sig
        yield "msg truncated", pk, msg[:-1], ctx, sig
    yield "msg extended", pk, msg + b"\x00", ctx, sig
    if ctx:
        yield "ctx bit", pk, msg, flip(ctx, rng.randrange(8 * len(ctx))), sig
        yield "ctx truncated", pk, msg, ctx[:-1], sig
    if len(ctx) < 255:
        yield "ctx extended", pk, msg, ctx + b"\x00", sig
    yield "ctx 256 bytes", pk, msg, bytes(256), sig
    if ctx:
        yield "ctx moved into msg", pk, ctx + msg, b"", sig
    for cut in (1, 15, 16, 17, 32):
        yield f"sig truncated {cut}", pk, msg, ctx, sig[:-cut]
        yield f"sig extended {cut}", pk, msg, ctx, sig + rng.randbytes(cut)
    yield "sig empty", pk, msg, ctx, b""
    yield "sig one byte 255", pk, msg, ctx, b"\xff"
    yield "sig one byte 0", pk, msg, ctx, b"\x00"
    yield "indicator random", pk, msg, ctx, bytes([rng.randrange(256)]) + sig[1:]
    if not stateless:
        # another leaf height with a consistent length
        for delta in (-1, 1, 8, -8):
            h = sig[0] + delta
            if 0 <= h < 255:
                d0, d1 = 255 - sig[0], 255 - h
                ib0, ib1 = (min(d0, 64) + 7) // 8, (min(d1, 64) + 7) // 8
                index = sig[17:17 + ib0].rjust(ib1, b"\x00")[-ib1:]
                body = sig[17 + ib0:17 + ib0 + 514]
                auth = sig[17 + ib0 + 514:]
                auth = (auth + rng.randbytes(16 * 255))[:16 * d1]
                yield f"height {h}", pk, msg, ctx, bytes([h]) + sig[1:17] + index + body + auth
        # leaf index outside the tree, or another leaf
        depth = 255 - sig[0]
        ib = (min(depth, 64) + 7) // 8
        index = int.from_bytes(sig[17:17 + ib], "big")
        for other in {index ^ 1, (1 << depth) % (1 << (8 * ib)), (1 << (8 * ib)) - 1, index + 2}:
            if other != index and other < (1 << (8 * ib)):
                yield f"leaf index {other}", pk, msg, ctx, sig[:17] + other.to_bytes(ib, "big") + sig[17 + ib:]
        # stateful body presented as stateless
        yield "stateful as stateless", pk, msg, ctx, b"\xff" + sig[1:] + bytes(5777 - n)
    else:
        yield "stateless as stateful", pk, msg, ctx, b"\x00" + sig[1:4619]


def load_reference(repo):
    import importlib.util
    spec = importlib.util.spec_from_file_location("shrincs_ref", os.path.join(repo, "impl", "shrincs.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["shrincs_ref"] = mod
    spec.loader.exec_module(mod)
    return mod


def check_nibble_sum(rng):
    """nibbleSum against a direct computation, on random and extreme 128-bit values."""
    ast = yulsim.Parser(yulsim.tokenize(ASM)).block()
    vm = yulsim.YulVM(b"")
    vm.funcs.append({s[1]: s for s in ast[1] if s[0] == "func"})
    values = [0, (1 << 128) - 1, 0xF, 0xF << 124] + [rng.getrandbits(128) for _ in range(5000)]
    for value in values:
        got = vm.eval(("call", "nibbleSum", [("lit", value)]), [{}])
        assert got == sum((value >> (4 * i)) & 0xF for i in range(32)), hex(value)
    print(f"nibbleSum: {len(values)} values")


def main():
    vectors = json.load(open(os.path.join(ROOT, "test", "vectors", "vectors.json")))["vectors"]
    rng = random.Random(0x5EED)
    check_nibble_sum(rng)
    print(f"{'vector':32} {'sig':>5} {'sha256':>6} {'exec gas (model)':>17} {'calldata gas':>13}")
    for v in vectors:
        pk, msg, ctx, sig = (bytes.fromhex(v[k]) for k in ("pk", "msg", "ctx", "sig"))
        ok, vm = sim_verify(pk, msg, ctx, sig)
        assert ok, f"{v['name']}: valid signature rejected"
        ok2, _ = sim_verify(pk, msg, ctx, sig, rng)
        assert ok2, f"{v['name']}: rejected with dirty memory and unpadded calldata"
        if len(msg) == 32 and not ctx:
            calldata, offsets = isig_calldata(pk, msg, sig)
            ok3, _ = run(calldata, offsets, {"pk": 48, "message": 32, "ctx": 0, "sig": len(sig)}, rng)
            assert ok3, f"{v['name']}: rejected through the ISigVerifier calldata layout"
        calldata, _ = abi_calldata(pk, msg, ctx, sig)
        cd_gas = sum(16 if b else 4 for b in calldata)
        print(f"{v['name']:32} {len(sig):5} {vm.sha_calls:6} {vm.gas:17} {cd_gas:13}")
    print(f"{len(vectors)} vectors accepted")

    if len(sys.argv) < 2:
        return
    ref = load_reference(sys.argv[1])
    fresh = int(sys.argv[2]) if len(sys.argv) > 2 else 40

    checked = accepted = 0
    for v in vectors:
        pk, msg, ctx, sig = (bytes.fromhex(v[k]) for k in ("pk", "msg", "ctx", "sig"))
        for label, mpk, mmsg, mctx, msig in mutations(pk, msg, ctx, sig, rng):
            expected = ref.shrincs_verify(mmsg, msig, mctx, mpk)
            got, _ = sim_verify(mpk, mmsg, mctx, msig, rng)
            assert got == expected, f"{v['name']} / {label}: assembly {got}, reference {expected}"
            checked += 1
            accepted += got
    print(f"{checked} mutated inputs: same result as the reference ({accepted} accepted)")

    # fresh signatures from the reference, on the published test keys
    sys.path.insert(0, HERE)
    import gen_vectors
    keys = [gen_vectors.K_UXMSS6, gen_vectors.K_BXMSS5, gen_vectors.K_UXMSS255]
    budget = [7, 32, 256]
    done = 0
    for i in range(fresh):
        k = rng.randrange(3)
        ctr = rng.randrange(budget[k])
        if i % 20 == 19:
            ctr = None
        msg = rng.randbytes(rng.choice([0, 1, 32, 32, 55, 56, 64, 119, 200, 1000]))
        ctx = rng.randbytes(rng.choice([0, 0, 1, 10, 31, 32, 200, 255]))
        opt_rand = rng.randbytes(16) if rng.randrange(2) else None
        sig = ref.shrincs_sign(msg, ctx, keys[k], ctr, opt_rand)
        pk = ref.shrincs_pubkey_from_seckey(keys[k])
        got, _ = sim_verify(pk, msg, ctx, sig, rng)
        assert got, f"fresh signature {i} rejected (key {k}, counter {ctr})"
        bad, _ = sim_verify(pk, msg, ctx, flip(sig, rng.randrange(8 * len(sig))), rng)
        assert not bad, f"fresh signature {i}: flipped bit accepted"
        done += 1
    print(f"{done} fresh signatures accepted, each rejected after one flipped bit")


if __name__ == "__main__":
    main()
