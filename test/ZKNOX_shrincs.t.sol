// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {ZKNOX_shrincs} from "../src/ZKNOX_shrincs.sol";
import {ISigVerifier} from "../src/IVerifier.sol";
import {ShrincsVectors} from "./vectors/ShrincsVectors.sol";

// Tests of the SHRINCS verifier against vectors produced by the reference implementation of the
// draft BIP (tools/gen_vectors.py). No dependency on forge-std: a failed `require` fails the test.
// The vectors are spread over several contracts to keep each of them under the code size limit.

abstract contract ShrincsTestBase {
    bool public constant IS_TEST = true;

    ZKNOX_shrincs internal verifier;

    function setUp() public {
        verifier = new ZKNOX_shrincs();
    }

    function _accept(bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) internal view {
        require(verifier.shrincsVerify(pk, message, ctx, sig), "valid signature rejected");
    }

    function _reject(bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) internal view {
        require(!verifier.shrincsVerify(pk, message, ctx, sig), "invalid signature accepted");
    }

    /// Copy of `data` with the low bit of byte `index` flipped.
    function _flip(bytes memory data, uint256 index) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        out[index] = out[index] ^ bytes1(0x01);
    }

    /// Copy of `data` without its last byte.
    function _truncate(bytes memory data) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        assembly ("memory-safe") {
            mstore(out, sub(mload(out), 1))
        }
    }
}

contract ShrincsStatefulTest is ShrincsTestBase {
    function test_official_uxmss6_ctr0() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.official_uxmss6_ctr0();
        _accept(pk, message, ctx, sig);
    }

    function test_official_uxmss6_ctr2() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.official_uxmss6_ctr2();
        _accept(pk, message, ctx, sig);
    }

    function test_official_bxmss5_ctr22() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.official_bxmss5_ctr22();
        _accept(pk, message, ctx, sig);
    }

    function test_uxmss255_ctr7_hash32() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.uxmss255_ctr7_hash32();
        _accept(pk, message, ctx, sig);
    }

    function test_uxmss255_ctr8_hash32() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.uxmss255_ctr8_hash32();
        _accept(pk, message, ctx, sig);
    }

    function test_bxmss5_ctr0_ctx255_empty() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.bxmss5_ctr0_ctx255_empty();
        _accept(pk, message, ctx, sig);
    }

    function test_bxmss5_ctr31_long() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.bxmss5_ctr31_long();
        _accept(pk, message, ctx, sig);
    }

    // The remaining tests use one vector: last leaf of an unbalanced tree of depth 6, 628 bytes:
    // leaf_height(1) || R(16) || leaf_index(1) || counter(2) || 32 chains(512) || 6 siblings(96).

    function test_uxmss6_ctr6_hash32() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.uxmss6_ctr6_hash32();
        _accept(pk, message, ctx, sig);
    }

    function test_reject_flipped_signature() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.uxmss6_ctr6_hash32();
        _reject(pk, message, ctx, _flip(sig, 0)); // leaf height
        _reject(pk, message, ctx, _flip(sig, 1)); // R
        _reject(pk, message, ctx, _flip(sig, 16));
        _reject(pk, message, ctx, _flip(sig, 17)); // leaf index
        _reject(pk, message, ctx, _flip(sig, 18)); // counter
        _reject(pk, message, ctx, _flip(sig, 19));
        _reject(pk, message, ctx, _flip(sig, 20)); // first chain
        _reject(pk, message, ctx, _flip(sig, 531)); // last chain
        _reject(pk, message, ctx, _flip(sig, 532)); // first sibling
        _reject(pk, message, ctx, _flip(sig, 627)); // last sibling
    }

    function test_reject_wrong_length() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.uxmss6_ctr6_hash32();
        _reject(pk, message, ctx, _truncate(sig));
        _reject(pk, message, ctx, bytes.concat(sig, hex"00"));
        _reject(pk, message, ctx, hex"");
        _reject(pk, message, ctx, hex"ff");
        _reject(_truncate(pk), message, ctx, sig);
        _reject(bytes.concat(pk, hex"00"), message, ctx, sig);
    }

    function test_reject_leaf_index_out_of_tree() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.uxmss6_ctr6_hash32();
        // depth 6: indexes 0 to 63 exist
        sig[17] = bytes1(0x40);
        _reject(pk, message, ctx, sig);
    }

    function test_reject_other_message_context_key() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.uxmss6_ctr6_hash32();
        _reject(pk, _flip(message, 0), ctx, sig);
        _reject(pk, message, hex"00", sig);
        _reject(pk, message, new bytes(256), sig);
        _reject(_flip(pk, 0), message, ctx, sig); // pk_seed
        _reject(_flip(pk, 16), message, ctx, sig); // sl_root, bound by the message hash
        _reject(_flip(pk, 32), message, ctx, sig); // sf_root
    }

    function test_ISigVerifier() public view {
        (bytes memory pk, bytes memory message,, bytes memory sig) = ShrincsVectors.uxmss6_ctr6_hash32();
        require(message.length == 32, "vector must sign a 32-byte hash");
        bytes32 digest = bytes32(message);
        require(verifier.verify(pk, digest, sig) == ISigVerifier.verify.selector, "valid signature rejected");
        require(verifier.verify(pk, digest, _flip(sig, 100)) == bytes4(0xFFFFFFFF), "invalid signature accepted");
        require(verifier.verify(pk, ~digest, sig) == bytes4(0xFFFFFFFF), "wrong hash accepted");
    }

    function test_setKey() public view {
        (bytes memory pk,,,) = ShrincsVectors.uxmss6_ctr6_hash32();
        require(keccak256(verifier.setKey(pk)) == keccak256(pk), "setKey must return the key");
    }
}

contract ShrincsStatefulDeepTest is ShrincsTestBase {
    function test_official_uxmss255_ctr64() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.official_uxmss255_ctr64();
        _accept(pk, message, ctx, sig);
    }

    function test_official_uxmss255_ctr254() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.official_uxmss255_ctr254();
        _accept(pk, message, ctx, sig);
    }

    function test_uxmss255_ctr62_ctx() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.uxmss255_ctr62_ctx();
        _accept(pk, message, ctx, sig);
        // depth 63: leaf index on 8 bytes, 2**63 is outside the tree
        sig[17] = bytes1(0x80);
        _reject(pk, message, ctx, sig);
    }

    function test_uxmss255_ctr63_ctx() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.uxmss255_ctr63_ctx();
        _accept(pk, message, ctx, sig);
        _reject(pk, message, hex"", sig);
    }

    function test_uxmss255_ctr255_hash32() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.uxmss255_ctr255_hash32();
        _accept(pk, message, ctx, sig);
        _reject(pk, message, ctx, _flip(sig, 4618));
    }
}

contract ShrincsStatelessTest is ShrincsTestBase {
    // 5777 bytes: 0xff || R(16) || FORS 10 x 14 x 16 (2240) || hypertree 5 x (35 + 9) x 16 (3520)

    function test_official_stateless() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.official_stateless();
        _accept(pk, message, ctx, sig);
    }

    function test_stateless_hash32_ctx_hedged() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.stateless_hash32_ctx_hedged();
        _accept(pk, message, ctx, sig);
    }

    function test_reject_flipped_signature() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.official_stateless();
        _reject(pk, message, ctx, _flip(sig, 0)); // indicator
        _reject(pk, message, ctx, _flip(sig, 1)); // R
        _reject(pk, message, ctx, _flip(sig, 17)); // first FORS secret value
        _reject(pk, message, ctx, _flip(sig, 2256)); // last FORS sibling
        _reject(pk, message, ctx, _flip(sig, 2257)); // first chain of layer 0
        _reject(pk, message, ctx, _flip(sig, 5776)); // last sibling of layer 4
    }

    function test_reject_other_inputs() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.official_stateless();
        _reject(pk, message, ctx, _truncate(sig));
        _reject(pk, message, ctx, bytes.concat(sig, hex"00"));
        _reject(pk, bytes.concat(message, hex"00"), ctx, sig);
        _reject(pk, message, hex"00", sig);
        _reject(_flip(pk, 0), message, ctx, sig); // pk_seed
        _reject(_flip(pk, 16), message, ctx, sig); // sl_root
        _reject(_flip(pk, 32), message, ctx, sig); // sf_root, bound by the message hash
    }
}

contract ShrincsStatelessLongTest is ShrincsTestBase {
    function test_stateless_long_ctx255() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            ShrincsVectors.stateless_long_ctx255();
        _accept(pk, message, ctx, sig);
        _reject(pk, message, _truncate(ctx), sig);
    }
}
