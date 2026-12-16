# ETHSHRINCS

ETHSHRINCS is a Solidity verifier for [SHRINCS](https://github.com/SHRINCS/shrincs-bip), the hash-based
post-quantum signature scheme proposed as a Bitcoin draft BIP. A SHRINCS key combines a compact stateful
signature (548 bytes for the first one) with a stateless fallback (5777 bytes) under a single 48-byte public
key. This repo provides:

* the on-chain [verifier](./src/ZKNOX_shrincs.sol), with the ZKNOX `ISigVerifier` interface used by the
  [kohaku](https://github.com/ethereum/kohaku/tree/master/packages/pq-account) hybrid accounts;
* Foundry [tests](./test) on signatures produced by the reference implementation of the specification and by
  [noble-post-quantum](https://github.com/paulmillr/noble-post-quantum);
* [tools](./tools) to regenerate the vectors and to cross-check the contract against both signers;
* **ETHSHRINCS**, a [second verifier](./src/ZKNOX_ethshrincs.sol): SHRINCS with Keccak-256 in place of
  SHA-256, about 2.5 times cheaper on chain and free of external calls (see [below](#ethshrincs-keccak-256)).

**This is an experimental work, not audited: DO NOT USE IN PRODUCTION, LOSS OF FUND WILL OCCUR.**

## SPECIFICATION

The contract implements `shrincs_verify` of the draft BIP "SHRINCS: A Compact Hash-Based Signature Scheme",
version 0.2.0 ([SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip), commit 0870b89). The draft is at
major version 0 and may change in incompatible ways.

Every hash is SHA-256 truncated to 16 bytes, computed with the precompile at address 2. The public key is
`pk_seed || sl_root || sf_root`, 16 bytes each. The first byte of the signature selects the component that
signed.

| Component | First byte | Size (bytes) | Layout |
|:--|:--|--:|:--|
| stateful (FXMSS tree of WOTS+C leaves) | `h`, 0 to 254 | 548 to 4619 | `h`, `R` (16), leaf index (1 to 8), counter (2), 32 chain values, `255 - h` siblings |
| stateless (SLH-DSA with n = 16, k = 10, a = 13, d = 5, h' = 9, w = 16) | 255 | 5777 | `0xff`, `R` (16), FORS (10 trees of height 13), 5 x (35 chain values, 9 siblings) |

Stateful verification:

1. The length must match `h` exactly and the leaf index must exist at depth `255 - h`.
2. `digest = H_msg_sf(R, pk_seed, sf_root, h, leaf_index, 0x00 || len(ctx) || ctx || sl_root || message)`.
3. WOTS+C: `H_grind(digest, counter)` gives 32 chain indexes of 4 bits, whose sum must be 240. Each chain is
   completed from its index up to 15 and the 32 tips are compressed into the leaf.
4. The siblings lead from the leaf to a root, which must equal `sf_root`.

Stateless verification:

1. `digest = H_msg_sl(R, pk_seed, sl_root, 0x00 || len(ctx) || ctx || sf_root || message)` gives 10 FORS leaf
   indexes of 13 bits, a tree index of 36 bits and a leaf index of 9 bits.
2. The 10 FORS roots are recomputed and compressed into the FORS public key.
3. Five XMSS layers: WOTS-TW public key from the signature of the current node (32 digits and a 3-digit
   checksum), then 9 siblings up to the root of the layer, which the next layer signs.
4. The root of the top layer must equal `sl_root`.

Each message hash includes the root of the other component, so a signature is bound to the whole public key.

The variants SHRINCS-B, SHRINCS-L and SHRINCS-B32 of
[BlockstreamResearch/shrincs-specification](https://github.com/BlockstreamResearch/shrincs-specification)
(32-byte public key, PORS+FP) are out of scope.

## INTEGRATION NOTES

* **Interface.**
    ```solidity
    // ISigVerifier: the 32-byte hash is the SHRINCS message, the context is empty
    function setKey(bytes calldata key) external pure returns (bytes memory);
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);

    // shrincs_verify of the specification
    function shrincsVerify(bytes calldata pk, bytes calldata message, bytes calldata ctx, bytes calldata sig)
        external view returns (bool);
    ```
* **Public keys.** `setKey` checks the length and returns the 48-byte key unchanged. The contract has no
  storage. `ZKNOX_shrincs_core.verify` is an internal library function for contracts that embed the verifier.
* **Signing with noble-post-quantum.** The `publicKey` of `shrincs.keygen` is the `key` of the contract.
  `verify(key, hash, sig)` accepts `shrincs.sign(hash, secretKey, { stateCounter })`, and
  `shrincsVerify(pk, message, ctx, sig)` accepts `shrincs.sign(message, secretKey, { stateCounter, context })`.
  Without `stateCounter`, noble signs on the stateless path.
* **Tree shape.** The signer chooses the shape of the stateful tree for each key. It is not part of the public
  key and the verifier reads the depth of the leaf from the signature. A leaf at depth `p` gives a signature of
  `531 + ceil(min(p, 64) / 8) + 16 p` bytes and costs about `67,400 + 360 p` gas.

    | Shape | Depth | Stateful signatures | Leaf depth |
    |:--|:--|--:|:--|
    | unbalanced (UXMSS) | `d`, 1 to 255 | `d + 1` | `q` for the q-th signature, `d` for the last one |
    | balanced (BXMSS) | `d`, 1 to 64 | `2^d` | `d` for all |

  A balanced tree of depth 10 gives 1024 signatures of 693 bytes at 71,000 gas each.
* **No state on chain.** The verifier does not know the signer's state counter and does not record used
  leaves. Signing two messages with the same stateful leaf allows forgeries: the signer must store the
  incremented counter before releasing a signature, and must sign on the stateless path when its state is
  lost or uncertain, for instance after a restore from the seed.
* **No domain binding.** `verify(key, hash, sig)` does not bind a chain id, a contract or a nonce. The account
  that calls it must put them in the hash.
* **Failure semantics.** Malformed inputs (key length, context over 255 bytes, signature length, leaf index
  outside the tree) and invalid signatures return `false`, or `0xFFFFFFFF` through `verify`. The call reverts
  only on a malformed ABI encoding or when a SHA-256 precompile call fails, which happens when gas runs out.

## INSTALLATION

The repo needs [Foundry](https://getfoundry.sh) and has no dependency, neither forge-std nor submodules.

* **Tests:**
    ```bash
    forge test --gas-report
    FOUNDRY_PROFILE=ir forge test        # via-IR build
    ```

32 SHRINCS tests (45 with ETHSHRINCS since 0.3.0) pass with both profiles (forge 1.5.1, solc 0.8.28 and 0.8.30). They accept 16 signatures of the
reference implementation and 8 signatures of noble-post-quantum, and reject modified signatures, messages,
contexts and keys.

## BENCHMARKS

Gas of the call to `shrincsVerify`, measured with `forge test -vvvv` (solc 0.8.28 or 0.8.30, default profile,
optimizer at 10,000 runs). Calldata gas is 16 per non-zero byte and 4 per zero byte of the whole ABI encoding,
for the messages of the test vectors (5 or 32 bytes).

| Signature | Size (bytes) | SHA-256 calls | Execution gas | Calldata gas |
|:--|--:|--:|--:|--:|
| stateful, leaf depth 1 | 548 | 245 | 67,744 | 11,072 |
| stateful, leaf depth 9 | 677 | 253 | 70,639 | 13,408 |
| stateful, leaf depth 64 | 1,563 | 308 | 90,400 | 27,696 |
| stateful, leaf depth 255 | 4,619 | 499 | 159,142 | 75,892 |
| stateless, 5 signatures | 5,777 | 1,498 to 1,633 | 419,527 to 451,507 | 94,408 |

The stateless cost depends on the WOTS-TW chain indexes, which follow from the signer's randomizer. The bound
is about 2,750 calls (510 chain steps per layer).

About three quarters of the execution gas is the cost of the SHA-256 precompile calls themselves (100 per
call, plus 60 and 12 per word): 51,116 at leaf depth 1 and 312,640 for the cheapest stateless signature. A
chain step costs 237 gas, 208 of them for the call. The via-IR build costs 3 to 5% more: the default profile
is the one to deploy. [DECISIONS.md](./DECISIONS.md) lists the optimizations and their measured effect.

## ETHSHRINCS (KECCAK-256)

ETHSHRINCS is SHRINCS (draft BIP v0.2.0) with every SHA-256 replaced by Keccak-256. Same parameters, same
addresses, same sizes: 48-byte public key, stateful signatures of 548 + 16(p - 1) bytes, stateless signatures
of 5777 bytes. Only the hashes differ ([ADR-010](./DECISIONS.md)):

* `T(pk_seed, ADRS, M) = Keccak-256(pk_seed || ADRS || M)[:16]`, without the 48-byte pad of SHRINCS;
* `H_msg` and the grinding hash: the SHRINCS inputs, hashed with Keccak-256;
* `PRF_msg`: HMAC-Keccak-256.

A SHRINCS signature is not an ETHSHRINCS signature and conversely. Signer: the ETHSHRINCS fork of
noble-post-quantum (branch `ethshrincs`, file `src/ethshrincs.ts`, export `ethshrincs` with the same API as
`shrincs`).

Gas of the call to `verify(bytes,bytes32,bytes)`, `forge test -vvvv --match-contract EthShrincsGasTest`
(solc 0.8.30, default profile, 32-byte messages):

| Signature | SHRINCS (SHA-256) | ETHSHRINCS (Keccak-256) |
|:--|--:|--:|
| stateful, leaf depth 1 | 68,048 | 29,657 |
| stateful, UXMSS counter 100 | | 47,461 |
| stateful, UXMSS counter 255 | | 78,923 |
| stateless | 421,486 | 171,338 |

The verifier has no external call: it can run in an EIP-8141 PROOF frame as it is. Vectors:
```bash
git clone -b ethshrincs <fork of noble-post-quantum>   # 1208-shrincs + src/ethshrincs.ts
(cd noble-post-quantum && npm ci --ignore-scripts)
node --no-warnings tools/ethshrincs_vectors.mjs noble-post-quantum
forge test --match-path test/ZKNOX_ethshrincs.t.sol
```

## CHECKS

The verdicts of the contract are compared with two independent signers and verifiers: the Python reference
implementation of the specification and noble-post-quantum (branch `1208-shrincs`, commit 666468b).

* **Vectors from the reference implementation.**
    ```bash
    git clone https://github.com/SHRINCS/shrincs-bip
    python3 -I tools/gen_vectors.py shrincs-bip
    ```
  The first six vectors use the inputs of the valid-signature vectors of the specification. Their SHA-256
  hashes equal the ones embedded in the tests of noble-post-quantum.

* **Signatures from noble-post-quantum.**
    ```bash
    git clone -b 1208-shrincs https://github.com/paulmillr/noble-post-quantum
    (cd noble-post-quantum && npm ci --ignore-scripts)
    node --no-warnings tools/noble_vectors.mjs noble-post-quantum              # vectors of the Foundry tests
    node --no-warnings tools/noble_vectors.mjs noble-post-quantum fuzz 1000    # test/vectors/noble_fuzz.json
    ```
  At commit 666468b the branch imports `_keccakP1600BI`, which `@noble/hashes` 2.5.0 does not export. SHRINCS
  does not use it. To load the module, replace that import with a stub:
    ```bash
    sed -i "s|^import { _keccakP1600BI as keccakP1600BI } from '@noble/hashes/sha3.js';|const keccakP1600BI = (..._a: unknown[]): void => { throw new Error('stub'); };|" noble-post-quantum/src/_hashes.ts
    ```

* **Replay on the compiled contract.**
    ```bash
    forge build
    anvil --silent &
    python3 -I tools/check_rpc.py http://127.0.0.1:8545 shrincs-bip
    ```
  `tools/check_rpc.py` installs the runtime bytecode on the node and sends every input with `eth_call`, once
  with the canonical ABI encoding and once with random bytes as padding and between the arguments. Results,
  identical for the default and the via-IR builds:
    - the 16 reference vectors and the 8 noble vectors are accepted, 10 of them also through
      `verify(bytes,bytes32,bytes)`;
    - 7659 noble fuzz cases get the verdict of noble's `verify`: 1000 valid noble signatures accepted, 6659
      modified inputs rejected;
    - 856 inputs modified from the reference vectors get the verdict of the reference `shrincs_verify` (all
      rejected): flipped bits in every field, wrong lengths, other leaf heights and indexes, swapped roots,
      other message or context;
    - gas starvation: with every gas limit from 21,000 up to the full cost, a call either runs out of gas or
      returns the right verdict, for a valid signature and for a modified one (steps of 1 on the 548-byte
      signature, of 17 on a stateless one).

* **Interpreter.** `tools/check.py` and `tools/check_noble.py` run the assembly block of the contract in a
  small Yul interpreter (`tools/yulsim.py`) on the same sets, without a Solidity compiler.
    ```bash
    python3 -I tools/check.py shrincs-bip 100
    python3 -I tools/check_noble.py shrincs-bip
    ```

## REPOSITORY LAYOUT

| Path | Content |
|:--|:--|
| `src/ZKNOX_shrincs.sol` | `ZKNOX_shrincs_core` (library, verification) and `ZKNOX_shrincs` (deployable verifier) |
| `src/ZKNOX_ethshrincs.sol` | `ZKNOX_ethshrincs_core` and `ZKNOX_ethshrincs`: the Keccak-256 variant |
| `src/IVerifier.sol` | `ISigVerifier`, copied from [ZKNoxHQ/InterfaceVerifier](https://github.com/ZKNOXHQ/InterfaceVerifier) |
| `test/ZKNOX_shrincs.t.sol` | tests on the vectors of the reference implementation |
| `test/ZKNOX_shrincs_noble.t.sol` | tests on signatures produced by noble-post-quantum |
| `test/ZKNOX_ethshrincs.t.sol` | tests of ETHSHRINCS on signatures of the noble fork, cross rejection, gas |
| `tools/ethshrincs_vectors.mjs` | signs with the ETHSHRINCS fork of noble-post-quantum |
| `test/vectors/` | the vectors, as JSON and as Solidity libraries |
| `tools/gen_vectors.py` | regenerates the reference vectors from a clone of shrincs-bip |
| `tools/noble_vectors.mjs` | signs with noble-post-quantum: vectors and fuzz set |
| `tools/check_rpc.py` | replays all the sets on the compiled contract, through a local node |
| `tools/yulsim.py`, `tools/check.py`, `tools/check_noble.py` | Yul interpreter and checks of the assembly block |
| `VERSION.md`, `DECISIONS.md` | changelog and design decisions |

## SECURITY

This repository has not been audited. The specification it follows is a draft, and its authors state that the
security proofs are future work.

The security of a SHRINCS key depends on the signer never using a stateful leaf twice. The verifier cannot
detect a reused leaf.

## REFERENCES

- [[SHRINCS]](https://github.com/SHRINCS/shrincs-bip) SHRINCS: A Compact Hash-Based Signature Scheme, draft BIP
- [[HBS-BTC]](https://eprint.iacr.org/2025/2203) Hash-based Signature Schemes for Bitcoin
- [[SHRINCS-B]](https://github.com/BlockstreamResearch/shrincs-specification) SHRINCS-B, SHRINCS-L and
  SHRINCS-B32 specification
- [[noble]](https://github.com/paulmillr/noble-post-quantum) noble-post-quantum, branch `1208-shrincs`
- [[InterfaceVerifier]](https://github.com/ZKNOXHQ/InterfaceVerifier) ZKNOX verifier interface
- [[pq-account]](https://github.com/ethereum/kohaku/tree/master/packages/pq-account) kohaku hybrid
  post-quantum account

## LICENSE

MIT, see [LICENSE](./LICENSE).
