// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {ISigVerifier} from "../src/IVerifier.sol";
import {ShrincsTestBase} from "./ZKNOX_shrincs.t.sol";
import {NobleVectors} from "./vectors/NobleVectors.sol";

// Signatures produced by noble-post-quantum (tools/noble_vectors.mjs), verified by the contract.

abstract contract ShrincsNobleBase is ShrincsTestBase {
    /// Accepts the vector, rejects it after one flipped bit in the last byte of the signature.
    function _check(bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) internal view {
        _accept(pk, message, ctx, sig);
        _reject(pk, message, ctx, _flip(sig, sig.length - 1));
    }

    /// Same vector through ISigVerifier: 32-byte message, empty context.
    function _checkHash(bytes memory pk, bytes memory message, bytes memory sig) internal view {
        require(message.length == 32, "vector must sign a 32-byte hash");
        require(
            verifier.verify(pk, bytes32(message), sig) == ISigVerifier.verify.selector, "valid signature rejected"
        );
    }
}

contract ShrincsNobleStatefulTest is ShrincsNobleBase {
    function test_noble_uxmss4_ctr0() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            NobleVectors.noble_uxmss4_ctr0();
        _check(pk, message, ctx, sig);
        _checkHash(pk, message, sig);
    }

    function test_noble_uxmss4_ctr4() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            NobleVectors.noble_uxmss4_ctr4();
        _check(pk, message, ctx, sig);
        _checkHash(pk, message, sig);
    }

    function test_noble_bxmss3_ctr5_ctx() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            NobleVectors.noble_bxmss3_ctr5_ctx();
        _check(pk, message, ctx, sig);
        _reject(pk, message, hex"", sig);
    }

    function test_noble_bxmss10_ctr777() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            NobleVectors.noble_bxmss10_ctr777();
        _check(pk, message, ctx, sig);
        _checkHash(pk, message, sig);
    }

    function test_noble_uxmss255_ctr100() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            NobleVectors.noble_uxmss255_ctr100();
        _check(pk, message, ctx, sig);
    }

    function test_noble_uxmss255_ctr255() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            NobleVectors.noble_uxmss255_ctr255();
        _check(pk, message, ctx, sig);
    }
}

contract ShrincsNobleStatelessTest is ShrincsNobleBase {
    function test_noble_stateless_hash32() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            NobleVectors.noble_stateless_hash32();
        _check(pk, message, ctx, sig);
        _checkHash(pk, message, sig);
    }

    function test_noble_stateless_long_ctx255() public view {
        (bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) =
            NobleVectors.noble_stateless_long_ctx255();
        _check(pk, message, ctx, sig);
    }
}
