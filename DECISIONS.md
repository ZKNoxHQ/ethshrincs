# Decisions

## ADR-001: target the draft BIP, version 0.2.0

The verifier implements `shrincs_verify` of github.com/SHRINCS/shrincs-bip at commit 0870b89 (version 0.2.0
of 2026-12-10): 48-byte public key, SHA-256 truncated to 16 bytes, WOTS+C with w = 16 on the stateful path,
FORS (k = 10, a = 13) and a 5 x 9 hypertree on the stateless path.

The variants SHRINCS-B, SHRINCS-L and SHRINCS-B32 of BlockstreamResearch/shrincs-specification (32-byte
public key, PORS+FP), which noble-post-quantum also implements, are out of scope. The draft is at major
version 0 and may change in incompatible ways.

## ADR-002: one SHA-256 precompile call per hash

Every tweaked hash calls the precompile at address 2 on `pk_seed || 0^48 || ADRS || M`. The precompile gives
no access to the midstate, so the first block is hashed again each time. A chain step costs 208 gas for the
call (100 + 60 + 12 x 4 words) plus 29 gas of stack and memory operations (see ADR-009).

## ADR-003: one assembly block, addresses as integers, results written in place

The 22-byte address is kept as an integer and written with a single `mstore` 10 bytes before its position,
its leading zero bytes falling on the zero padding. The precompile is called with a 16-byte return size, which
truncates the digest and writes each node where the next hash reads it (left or right child, next chain
step). The four calldata arguments are saved to memory first and the work is done in Yul functions with few
variables each, to stay within the stack limit of the legacy pipeline.

## ADR-004: which precompile calls are checked

SHA-256 accepts any input, so the call fails only when it runs out of gas. The caller then keeps at most 1/64
of the gas available before the call.

- Chain hashes (since 0.2.0): the result of each call, 1 on success, is added to the address of the next
  hash. The address is carried across the chains of a Winternitz key and compared at the end with the value
  it has when every call succeeded. A failed call reverts. This costs one comparison per key.
- Inner message hash: it has the length of the message. After a failure on a very long message the caller
  could keep enough gas to continue, with a digest that no longer depends on the message. This call is
  checked and reverts.
- Other hashes (compressions, Merkle nodes, FORS leaves, grinding, outer message hash): fixed length of at
  most 646 bytes, 312 gas. After a failure the caller keeps under 5 gas. Each of them is followed by another
  precompile call (100 gas at least) or by the final comparison, so the verification cannot complete. Their
  result is dropped.

The gas starvation sweeps of `tools/check_rpc.py` exercise this on the compiled contract.

## ADR-005: the verifier keeps no state

`shrincs_verify` is a function of (public key, message, context, signature). It does not see the signer's
state counter and accepts any leaf that authenticates to `sf_root`. The contract therefore has no storage.

SHRINCS has no key rotation: moving from the stateful to the stateless path changes the first byte of the
signature, not the public key. Replacing the public key of an account, and recording used leaves if wanted,
are decisions of the account contract and are not implemented here.

## ADR-006: mapping to ISigVerifier

`verify(key, hash, signature)` verifies the 32-byte hash as the SHRINCS message with an empty context. The
hash is read in place from the calldata (`msg.data[0x24:0x44]`). `setKey` returns the 48-byte key unchanged.
`shrincsVerify(pk, message, ctx, sig)` exposes the full interface of the specification.

## ADR-007: how version 0.1.0 was checked

No Solidity compiler was available in the session that produced this version. The assembly block of
`src/ZKNOX_shrincs.sol` was extracted from the source and executed with the Yul interpreter of
`tools/yulsim.py`, against vectors and verdicts of the reference implementation (`tools/check.py`).

This covers the logic of the block: offsets, addresses, memory layout, rejection cases. It does not cover what
solc adds or decides: syntax and type errors, stack depth, ABI decoding, the optimizer, gas. The gas figures
of the README come from an opcode cost model in the interpreter and are estimates.

Update, version 0.1.2: the contract compiles unchanged with solc 0.8.28, default and via-IR pipelines, and
`forge test` passes. `tools/check_rpc.py` replays the same sets on the compiled bytecode. The gas figures of
the README are now measured. The model was within 2% of the measurement on every row.

## ADR-008: deploy the default pipeline build

Both pipelines compile and pass. Measured on the vectors at version 0.2.0, the via-IR build costs 3 to 5%
more (70,059 against 67,744 at leaf depth 1, 440,460 against 419,527 stateless), with a larger runtime
(3,462 bytes against 3,188). The default profile (legacy pipeline, optimizer at 10,000 runs) is the reference
build; `[profile.ir]` stays as a second compilation check.

## ADR-009: straight-line chain steps, address carried across chains

At version 0.1.2 the precompile calls accounted for 51,116 of the 79,744 gas of the shortest stateful
signature. The rest was loop and stack code, measured with an opcode profile of the compiled contract
(`debug_traceCall`). Changes kept in 0.2.0, with the gas of the shortest stateful signature and of the
cheapest stateless vector after each:

| Change | Stateful, depth 1 | Stateless |
|:--|--:|--:|
| version 0.1.2 | 79,744 | 494,422 |
| chain and Merkle loops in do-while form, driven by pointers; call result added to the address | 73,953 | 454,167 |
| chain steps as blocks of 8, 4, 2 and 1 in straight line, one test per bit of the chain index | 68,258 | 423,247 |
| address carried across chains with a final check, Merkle constants hoisted | 67,840 | 420,052 |
| chain values read with `calldataload` | 67,744 | 419,527 |

A chain of 15 - i steps runs the blocks whose bit is clear in i. A block of 2^k steps sets bit k of the hash
index and leaves the lower bits unchanged, so the four tests read the address itself. A step is one `mstore`
of the address, the call and one addition: 29 gas besides the call.

What remains besides the precompile calls, for the stateless vector (106,900 gas): chain steps 35%, per-chain
code 32% (four tests, load, tip copy, loop), Merkle levels 24%, the rest 9%.

Measured and not kept: the via-IR pipeline (ADR-008); optimizer runs at 200 or 1,000,000 and the Yul
optimizer switched off, all within 0.1% of the default.

Not done: unrolling the loop over the 35 chains would save an estimated 1.5% for about 9 KB of code;
dispatching a chain with a jump table needs computed jumps, which Solidity's inline assembly does not have.

## ADR-010: ETHSHRINCS, the Keccak-256 variant

SHRINCS fixes SHA-256 (truncated to n = 16 bytes) for every hash. On Ethereum SHA-256 is a precompile call
(about 208 gas per chain step), Keccak-256 is an opcode (30 + 6 per word, no call). ETHSHRINCS keeps every
structure, address and size of the draft BIP v0.2.0 and changes only the hash:

* tweaked hash: `T(pk_seed, ADRS, M) = Keccak-256(pk_seed || ADRS || M)[:16]`. The 48-byte zero pad of SHRINCS
  fills the SHA-256 block so the pk_seed midstate can be reused; Keccak has no such midstate, so the pad is
  dropped;
* `H_msg`, the grinding hash and the leaf hashes: the same inputs, Keccak-256 in place of SHA-256;
* `PRF_msg`: HMAC with Keccak-256 (block of 136 bytes), same keys and inputs.

The two variants are separate schemes: a key or a signature of one is never valid for the other (tested).

Layout in the contract: pk_seed (16 bytes) is stored 16 bytes before the address (22 bytes), at the end of the
word that precedes it. Each address word written with `mstore` also carries the last 10 bytes of pk_seed in its
top 80 bits, so a hash is one `mstore` of the address, one `keccak256` over `pk_seed || ADRS || M`, and one
`mstore` of the result. The code of `ZKNOX_shrincs` is kept otherwise (straight-line chain blocks, address
carried across chains, ADR-009), with `staticcall(gas(), 2, ...)` replaced by `keccak256`.

The runtime has no `CALL`, `STATICCALL`, `DELEGATECALL`, `EXTCODE*` or storage access: it is a pure function of
its calldata, which EIP-8141 PROOF frames require. Signer: ETHSHRINCS fork of noble-post-quantum
(`src/ethshrincs.ts`, branch `ethshrincs` on top of `1208-shrincs` @666468b).
