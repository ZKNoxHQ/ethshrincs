// SPDX-License-Identifier: MIT
// ZKNOX Contracts
pragma solidity ^0.8.25;

import {ISigVerifier} from "./IVerifier.sol";

/**
 * @title SHRINCS verification core
 * @notice Verifies SHRINCS signatures as specified by the draft BIP "SHRINCS: A Compact Hash-Based
 * Signature Scheme", version 0.2.0 (github.com/SHRINCS/shrincs-bip, commit 0870b89).
 *
 * A public key is `pk_seed || sl_root || sf_root` (3 x 16 bytes). The first signature byte selects
 * the component that signed:
 *   - 255       : stateless component (SLH-DSA, FORS + 5-layer WOTS-TW hypertree), 5777 bytes,
 *                 accepted when the recomputed hypertree root equals `sl_root`;
 *   - h in 0-254: stateful component (WOTS+C leaf at height h of the FXMSS tree), 548-4619 bytes,
 *                 accepted when the recomputed FXMSS root equals `sf_root`.
 * Verification is a pure function of (pk, message, ctx, sig): it reads and writes no storage and it
 * does not know the signer's state counter.
 *
 * Every hash is SHA-256 (precompile 0x02) truncated to 16 bytes. The tweaked hashes take
 * `pk_seed || 0^48 || ADRS || M` with a 22-byte address
 *   ADRS = height(1) || index(8) || type(1) || word1(4) || word2(4) || word3(4)
 * handled below as one integer `(height << 168) | (index << 104) | (type << 96) | (word1 << 64) |
 * (word2 << 32) | word3`.
 *
 * Memory, relative to the free memory pointer `m` (used as scratch, never allocated):
 *   A = m + 0x000 : pk_seed || 0^48 | ADRS at +0x40 | one or two 16-byte nodes at +0x56
 *   B = m + 0x0a0 : pk_seed || 0^48 | ADRS at +0x40 | up to 35 chain tips at +0x56
 *   C = m + 0x340 : calldata pointers of the four arguments
 *   X = m + 0x420 : input of the message hash
 * An address is written with `mstore(buffer + 0x36, adrs)`: its 10 leading zero bytes land on the
 * zero padding and its 22 significant bytes at +0x40.
 *
 * The SHA-256 precompile can only fail by running out of gas, and the caller then keeps at most 1/64
 * of the gas the call needed.
 *   - Chain hashes: the result of each call (1) is added to the address of the next hash, and that
 *     address must reach its expected final value, so a failed call makes the verification revert.
 *   - Inner message hash: it has the length of the message, and its result is checked.
 *   - Other hashes: they have a fixed length of at most 646 bytes (312 gas). After a failure under
 *     5 gas are left and the verification cannot continue, so their result is not checked.
 */
library ZKNOX_shrincs_core {
    /// @notice `shrincs_verify` of the specification.
    /// @param pk 48-byte public key `pk_seed || sl_root || sf_root`.
    /// @param message Message, of any length.
    /// @param ctx Context, at most 255 bytes.
    /// @param sig Stateful or stateless signature.
    /// @return ok True if and only if the signature is valid. Malformed inputs return false.
    function verify(bytes calldata pk, bytes calldata message, bytes calldata ctx, bytes calldata sig)
        internal
        view
        returns (bool ok)
    {
        assembly ("memory-safe") {
            // Sum of the 32 nibbles of a 128-bit value.
            function nibbleSum(v) -> s {
                s := add(and(v, 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f), and(shr(4, v), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f))
                s := add(and(s, 0x00ff00ff00ff00ff00ff00ff00ff00ff), and(shr(8, s), 0x00ff00ff00ff00ff00ff00ff00ff00ff))
                s := and(shr(112, mul(s, 0x00010001000100010001000100010001)), 0xffff)
            }

            // Winternitz public key from a signature (wots_tw_pubkey_from_sig, wots_c_pubkey_from_sig).
            //   sp  : calldata pointer to the chain values, en : end of the chain values
            //   dg  : chain indexes, 4 bits each, the index of chain 0 in the top nibble of the word
            //   ab  : ADRS of the chain hashes with chain_index = hash_index = 0 (type 0 or 16)
            //   dst : memory position receiving the 16-byte compressed public key
            // The address of the compression (type 1 or 17) is ab with the type incremented.
            function wotsPk(m, sp, en, dg, ab, dst) {
                let np := add(m, 0x56)
                let ap := add(m, 0x36)
                // the tip of the chain read at sp is kept at sp + dl, in buffer B
                let dl := sub(add(m, 0xf6), sp)
                let ln := add(0x56, sub(en, sp))
                mstore(add(m, 0xd6), add(ab, shl(96, 1)))
                // a is the address of the next chain hash. hash_index is its low word and chain_index the
                // word above: a chain ends with hash_index = 15, and adding 0xfffffff1 moves to
                // hash_index = 0 of the next chain. Each hash adds the result of the precompile call
                // (1) to a, so a ends at fin if and only if every call succeeded.
                let fin := add(sub(ab, 0xfffffff1), shl(28, sub(en, sp)))
                let a := sub(ab, 0xfffffff1)
                for {} 1 {} {
                    // chain value, followed by 16 bytes that are not hashed
                    mstore(np, calldataload(sp))
                    // start at the signed index, the top nibble of dg
                    a := add(add(a, 0xfffffff1), shr(252, dg))
                    // 15 - index steps: blocks of 8, 4, 2 and 1, one for each clear bit of the index.
                    // A block of 2^k steps sets bit k of hash_index and leaves the lower bits unchanged.
                    if iszero(and(a, 8)) {
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                    }
                    if iszero(and(a, 4)) {
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                    }
                    if iszero(and(a, 2)) {
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                    }
                    if iszero(and(a, 1)) {
                        mstore(ap, a)
                        a := add(a, staticcall(gas(), 2, m, 0x66, np, 0x10))
                    }
                    mstore(add(sp, dl), mload(np))
                    sp := add(sp, 0x10)
                    dg := shl(4, dg)
                    if iszero(lt(sp, en)) { break }
                }
                if xor(a, fin) { revert(0, 0) }
                pop(staticcall(gas(), 2, add(m, 0xa0), ln, dst, 0x10))
            }

            // Merkle root from an authentication path, stateless address layout (XMSS and FORS):
            // the parent of level k has tree_height k + 1 (word2) and tree_index ix >> (k + 1) (word3).
            //   ap : calldata pointer to the siblings, en : end of the siblings (at least one)
            //   ix : index of the starting node, which is already in buffer A at +0x56 + 16 * (ix & 1)
            //   ab : ADRS with word2 = word3 = 0
            // Each parent is written where the next level reads it: at +0x56 as a left child, +0x66 as a
            // right child. The sibling goes to the other slot, (A + 0x56) + (A + 0x66) - node position.
            function merkleSl(m, ap, en, ix, ab) -> r {
                let n0 := add(m, 0x56)
                let a0 := add(m, 0x36)
                let c := add(n0, add(m, 0x66))
                let pos := add(n0, shl(4, and(ix, 1)))
                for {} 1 {} {
                    calldatacopy(sub(c, pos), ap, 0x10)
                    ix := shr(1, ix)
                    ab := add(ab, 0x100000000)
                    mstore(a0, or(ab, ix))
                    pos := add(n0, shl(4, and(ix, 1)))
                    pop(staticcall(gas(), 2, m, 0x76, pos, 0x10))
                    ap := add(ap, 0x10)
                    if iszero(lt(ap, en)) { break }
                }
                r := shr(128, mload(pos))
            }

            // Merkle root from an authentication path, stateful address layout (fxmss_pubkey_from_sig):
            // the parent of level k is FxmssTree(node_height = lh + k + 1, node_index = li >> (k + 1)).
            //   ap : calldata pointer to the 255 - lh siblings (at least one)
            //   li : leaf index, the leaf is already in buffer A at +0x56 + 16 * (li & 1)
            //   lh : leaf height
            function merkleSf(m, ap, li, lh) -> r {
                let n0 := add(m, 0x56)
                let a0 := add(m, 0x36)
                let c := add(n0, add(m, 0x66))
                let pos := add(n0, shl(4, and(li, 1)))
                let en := add(ap, shl(4, sub(255, lh)))
                // node_height || node_index = 0 || type 18
                let hb := or(shl(168, lh), shl(96, 18))
                for {} 1 {} {
                    calldatacopy(sub(c, pos), ap, 0x10)
                    li := shr(1, li)
                    hb := add(hb, 0x1000000000000000000000000000000000000000000)
                    mstore(a0, or(hb, shl(104, li)))
                    pos := add(n0, shl(4, and(li, 1)))
                    pop(staticcall(gas(), 2, m, 0x76, pos, 0x10))
                    ap := add(ap, 0x10)
                    if iszero(lt(ap, en)) { break }
                }
                r := shr(128, mload(pos))
            }

            // FORS public key from a signature (fors_pubkey_from_sig).
            //   sp : calldata pointer to the FORS signature, 10 x (secret value || 13 siblings)
            //   d  : message digest: 10 x 13-bit leaf indexes, then tree_index and leaf_index
            function forsRoot(m, sp, d) -> r {
                // ForsTree address: layer 0 || tree_address || type 3 || keypair_index
                let fb := or(or(shl(104, and(shr(80, d), 0xfffffffff)), shl(96, 3)), shl(64, and(shr(64, d), 0x1ff)))
                for { let i := 0 } lt(i, 10) { i := add(i, 1) } {
                    let t := or(shl(13, i), and(shr(sub(243, mul(13, i)), d), 0x1fff))
                    calldatacopy(add(m, 0x56), sp, 0x10)
                    mstore(add(m, 0x36), or(fb, t))
                    pop(staticcall(gas(), 2, m, 0x66, add(add(m, 0x56), shl(4, and(t, 1))), 0x10))
                    mstore(add(add(m, 0xf6), shl(4, i)), shl(128, merkleSl(m, add(sp, 0x10), add(sp, 0xe0), t, fb)))
                    sp := add(sp, 0xe0)
                }
                // T_k over the 10 roots, ForsRoots address (type 4)
                mstore(add(m, 0xd6), add(fb, shl(96, 1)))
                pop(staticcall(gas(), 2, add(m, 0xa0), 0xf6, 0x00, 0x20))
                r := shr(128, mload(0x00))
            }

            // Hypertree root (hypertree_verify without the final comparison).
            //   sp : calldata pointer to the 5 XMSS signatures, each 35 chain values || 9 siblings
            //   nd : FORS public key, signed by the bottom layer
            //   tr : tree index, kp : leaf index
            function hyper(m, sp, nd, tr, kp) -> r {
                r := nd
                for { let ly := 0 } lt(ly, 5) { ly := add(ly, 1) } {
                    let ab := or(shl(168, ly), shl(104, tr))
                    // 32 message digits, then the 3 digits of the checksum 480 - sum(digits)
                    wotsPk(
                        m,
                        sp,
                        add(sp, 0x230),
                        shl(116, or(shl(12, r), sub(480, nibbleSum(r)))),
                        or(ab, shl(64, kp)),
                        add(add(m, 0x56), shl(4, and(kp, 1)))
                    )
                    r := merkleSl(m, add(sp, 0x230), add(sp, 0x2c0), kp, or(ab, shl(96, 2)))
                    sp := add(sp, 0x2c0)
                    kp := and(tr, 0x1ff)
                    tr := shr(9, tr)
                }
            }

            // Message digest H_msg_sl / H_msg_sf. The caller has written R || pk_seed at X and the
            // fixed part of the inner input at X + 0x20, ending with 0x00 || len(ctx) right before p.
            //   p  : memory position of the context inside the inner input
            //   ro : calldata pointer to the root of the other component, which binds the two keys
            //   tw : tail of the outer input, tl : length of the outer input
            function hmsg(m, p, ro, tw, tl) -> d {
                let n := mload(add(m, 0x3c0))
                calldatacopy(p, mload(add(m, 0x3a0)), n)
                p := add(p, n)
                calldatacopy(p, ro, 0x10)
                n := mload(add(m, 0x380))
                calldatacopy(add(p, 0x10), mload(add(m, 0x360)), n)
                let x := add(m, 0x420)
                // the only hash of variable length: its failure is checked, see the note on the precompile
                if iszero(staticcall(gas(), 2, x, sub(add(add(p, 0x10), n), x), add(x, 0x20), 0x20)) { revert(0, 0) }
                mstore(add(x, 0x40), tw)
                pop(staticcall(gas(), 2, x, tl, 0x00, 0x20))
                d := mload(0x00)
            }

            // Stateless path (slh_dsa_verify on sf_root || message).
            //   sg : calldata pointer to the signature, w : pk_seed || sl_root
            function verifySl(m, sg, w) -> res {
                // inner input: R || pk_seed || sl_root || 0x00 || len(ctx) || ctx || sf_root || message
                mstore(add(m, 0x440), or(shl(128, w), shl(112, mload(add(m, 0x3c0)))))
                // outer input: R || pk_seed || inner || 0^4
                let d := hmsg(m, add(m, 0x452), add(mload(add(m, 0x340)), 32), 0, 0x44)
                let r := forsRoot(m, add(sg, 0x11), d)
                r := hyper(m, add(sg, 0x8d1), r, and(shr(80, d), 0xfffffffff), and(shr(64, d), 0x1ff))
                res := eq(r, and(w, 0xffffffffffffffffffffffffffffffff))
            }

            // Stateful digest H_msg_sf for the leaf (lh, li).
            function sfDigest(m, lh, li) -> d {
                let pk0 := mload(add(m, 0x340))
                // inner input: R || pk_seed || sf_root || leaf_height || leaf_index || 0x00 || len(ctx)
                //              || ctx || sl_root || message
                mstore(
                    add(m, 0x440),
                    or(
                        shl(128, shr(128, calldataload(add(pk0, 32)))),
                        or(shl(120, lh), or(shl(56, li), shl(40, mload(add(m, 0x3c0)))))
                    )
                )
                // outer input: R || pk_seed || inner || leaf_height || leaf_index
                d := hmsg(m, add(m, 0x45b), add(pk0, 16), or(shl(248, lh), shl(184, li)), 0x49)
            }

            // Stateful path once the leaf position is known (fxmss_pubkey_from_sig).
            //   fp : calldata pointer to counter(2) || 32 chain values || 255 - lh siblings
            function sfCore(m, fp, lh, li) -> res {
                let d := sfDigest(m, lh, li)
                let ab := or(shl(168, lh), shl(104, li))
                // H_grind input: pk_seed || 0^48 || ADRS[0:10] (type 22) || digest || 0^8 || counter
                mstore(add(m, 0x36), or(ab, shl(96, 22)))
                mstore(add(m, 0x4a), d)
                mstore(add(m, 0x6a), shl(176, shr(240, calldataload(fp))))
                pop(staticcall(gas(), 2, m, 0x74, 0x00, 0x20))
                // 32 chain indexes in the top 128 bits of the digest
                d := mload(0x00)
                // WOTS+C: the 32 chain indexes must sum to WOTS_C_CONSTANT_SUM
                if iszero(eq(nibbleSum(shr(128, d)), 240)) { leave }
                wotsPk(m, add(fp, 2), add(fp, 514), d, or(ab, shl(96, 16)), add(add(m, 0x56), shl(4, and(li, 1))))
                res := eq(merkleSf(m, add(fp, 514), li, lh), shr(128, calldataload(add(mload(add(m, 0x340)), 32))))
            }

            // Stateful path: parse the header leaf_height(1) || R(16) || leaf_index(1 to 8).
            //   sl : signature length, lh : leaf height (the indicator byte, 0 to 254)
            function verifySf(m, sg, sl, lh) -> res {
                let nb := sub(255, lh)
                // the leaf index takes ceil(min(depth, 64) / 8) bytes
                let ib := 8
                if lt(nb, 64) { ib := shr(3, add(nb, 7)) }
                // exact length: 1 + 16 + ib + 2 + 32 * 16 + depth * 16
                if iszero(eq(sl, add(add(531, ib), shl(4, nb)))) { leave }
                let li := shr(sub(256, shl(3, ib)), calldataload(add(sg, 17)))
                // the index must exist at that depth
                if lt(nb, 64) { if shr(nb, li) { leave } }
                res := sfCore(m, add(add(sg, 17), ib), lh, li)
            }

            function run(m) -> res {
                let sg := mload(add(m, 0x3e0))
                let w := calldataload(mload(add(m, 0x340)))
                // first SHA-256 block of every tweaked hash: pk_seed || 0^48
                mstore(m, shl(128, shr(128, w)))
                mstore(add(m, 0x20), 0)
                mstore(add(m, 0xa0), shl(128, shr(128, w)))
                mstore(add(m, 0xc0), 0)
                // R || pk_seed opens both message hashes
                mstore(add(m, 0x420), or(shl(128, shr(128, calldataload(add(sg, 1)))), shr(128, w)))
                let ind := byte(0, calldataload(sg))
                if eq(ind, 255) {
                    if eq(mload(add(m, 0x400)), 5777) { res := verifySl(m, sg, w) }
                    leave
                }
                res := verifySf(m, sg, mload(add(m, 0x400)), ind)
            }

            if and(eq(pk.length, 48), lt(ctx.length, 256)) {
                let m := mload(0x40)
                mstore(add(m, 0x340), pk.offset)
                mstore(add(m, 0x360), message.offset)
                mstore(add(m, 0x380), message.length)
                mstore(add(m, 0x3a0), ctx.offset)
                mstore(add(m, 0x3c0), ctx.length)
                mstore(add(m, 0x3e0), sig.offset)
                mstore(add(m, 0x400), sig.length)
                ok := run(m)
            }
        }
    }
}

/**
 * @title SHRINCS verifier
 * @notice Stateless contract exposing the SHRINCS verification, with the ZKNOX `ISigVerifier`
 * interface used by the hybrid accounts and with the full interface of the specification.
 *
 * @custom:stateless
 */
contract ZKNOX_shrincs is ISigVerifier {
    /// @notice Returns the key the account must store: the 48-byte public key itself.
    function setKey(bytes calldata key) external pure returns (bytes memory) {
        require(key.length == 48, "SHRINCS: public key length != 48");
        return key;
    }

    /// @inheritdoc ISigVerifier
    /// @dev The 32-byte hash is the SHRINCS message, with an empty context. It is the second word of
    /// the ABI encoding, so it is read in place as `msg.data[0x24:0x44]`.
    function verify(bytes calldata key, bytes32, bytes calldata signature) external view returns (bytes4) {
        if (ZKNOX_shrincs_core.verify(key, msg.data[0x24:0x44], msg.data[0:0], signature)) {
            return ISigVerifier.verify.selector;
        }
        return 0xFFFFFFFF;
    }

    /// @notice `shrincs_verify(message, signature, ctx, shrincs_pubkey)` of the specification.
    function shrincsVerify(bytes calldata pk, bytes calldata message, bytes calldata ctx, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return ZKNOX_shrincs_core.verify(pk, message, ctx, sig);
    }
}
