// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {ZKNOX_ethshrincs} from "../src/ZKNOX_ethshrincs.sol";
import {ZKNOX_shrincs} from "../src/ZKNOX_shrincs.sol";
import {ISigVerifier} from "../src/IVerifier.sol";
import {EthShrincsVectors} from "./vectors/EthShrincsVectors.sol";
import {NobleVectors} from "./vectors/NobleVectors.sol";

// Tests of the ETHSHRINCS verifier (SHRINCS with Keccak-256) against signatures of the ETHSHRINCS fork of
// noble-post-quantum (tools/ethshrincs_vectors.mjs). No dependency on forge-std.

abstract contract EthShrincsTestBase {
    bool public constant IS_TEST = true;

    ZKNOX_ethshrincs internal verifier;

    function setUp() public {
        verifier = new ZKNOX_ethshrincs();
    }

    function _accept(bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) internal view {
        require(verifier.shrincsVerify(pk, message, ctx, sig), "valid signature rejected");
    }

    function _reject(bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) internal view {
        require(!verifier.shrincsVerify(pk, message, ctx, sig), "invalid signature accepted");
    }

    function _flip(bytes memory data, uint256 index) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        out[index] = out[index] ^ bytes1(0x01);
    }

    /// Accepts the vector; rejects it with a flipped bit in the signature (first chain value and last byte),
    /// in the message, in the public key and with a truncated signature.
    function _check(bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig) internal view {
        _accept(pk, message, ctx, sig);
        _reject(pk, message, ctx, _flip(sig, sig.length - 1));
        _reject(pk, message, ctx, _flip(sig, 40));
        _reject(_flip(pk, 47), message, ctx, sig);
        _reject(_flip(pk, 0), message, ctx, sig);
        if (message.length > 0) _reject(pk, _flip(message, 0), ctx, sig);
        bytes memory t = bytes.concat(sig);
        assembly ("memory-safe") {
            mstore(t, sub(mload(t), 1))
        }
        _reject(pk, message, ctx, t);
    }

    function _checkHash(bytes memory pk, bytes memory message, bytes memory sig) internal view {
        require(message.length == 32, "vector must sign a 32-byte hash");
        require(verifier.verify(pk, bytes32(message), sig) == ISigVerifier.verify.selector, "valid signature rejected");
    }
}

contract EthShrincsStatefulTest is EthShrincsTestBase {
    function test_keccak_uxmss4_ctr0() public view {
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) = EthShrincsVectors.keccak_uxmss4_ctr0();
        _check(pk, m, c, s);
        _checkHash(pk, m, s);
    }

    function test_keccak_uxmss4_ctr4() public view {
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) = EthShrincsVectors.keccak_uxmss4_ctr4();
        _check(pk, m, c, s);
        _checkHash(pk, m, s);
    }

    function test_keccak_bxmss3_ctr5_ctx() public view {
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) = EthShrincsVectors.keccak_bxmss3_ctr5_ctx();
        _check(pk, m, c, s);
        _reject(pk, m, hex"", s);
    }

    function test_keccak_bxmss10_ctr777() public view {
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) = EthShrincsVectors.keccak_bxmss10_ctr777();
        _check(pk, m, c, s);
        _checkHash(pk, m, s);
    }

    function test_keccak_uxmss255_ctr100() public view {
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) = EthShrincsVectors.keccak_uxmss255_ctr100();
        _check(pk, m, c, s);
    }

    function test_keccak_uxmss255_ctr255() public view {
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) = EthShrincsVectors.keccak_uxmss255_ctr255();
        _check(pk, m, c, s);
    }
}

contract EthShrincsStatelessTest is EthShrincsTestBase {
    function test_keccak_stateless_hash32() public view {
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) = EthShrincsVectors.keccak_stateless_hash32();
        _check(pk, m, c, s);
        _checkHash(pk, m, s);
    }

    function test_keccak_stateless_long_ctx255() public view {
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) =
            EthShrincsVectors.keccak_stateless_long_ctx255();
        _check(pk, m, c, s);
    }
}

/// The two variants never accept each other's signatures.
contract EthShrincsCrossVariantTest is EthShrincsTestBase {
    function test_sha256_signatures_rejected() public view {
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) = NobleVectors.noble_uxmss4_ctr0();
        _reject(pk, m, c, s);
        (pk, m, c, s) = NobleVectors.noble_stateless_hash32();
        _reject(pk, m, c, s);
    }

    function test_keccak_signatures_rejected_by_shrincs() public {
        ZKNOX_shrincs sha = new ZKNOX_shrincs();
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) = EthShrincsVectors.keccak_uxmss4_ctr0();
        require(!sha.shrincsVerify(pk, m, c, s), "SHRINCS accepts an ETHSHRINCS signature");
        (pk, m, c, s) = EthShrincsVectors.keccak_stateless_hash32();
        require(!sha.shrincsVerify(pk, m, c, s), "SHRINCS accepts an ETHSHRINCS signature");
    }

    function test_malformed() public view {
        (bytes memory pk, bytes memory m, bytes memory c, bytes memory s) = EthShrincsVectors.keccak_uxmss4_ctr0();
        _reject(bytes.concat(pk, hex"00"), m, c, s); // 49-byte key
        _reject(pk, m, new bytes(256), s); // context over 255 bytes
        _reject(pk, m, c, hex""); // empty signature
        bytes memory wrongDepth = bytes.concat(s);
        wrongDepth[0] = bytes1(uint8(wrongDepth[0]) - 1); // claims a deeper leaf
        _reject(pk, m, c, wrongDepth);
    }
}

/// Execution gas of the ETHSHRINCS verification next to SHRINCS (SHA-256) for the same tree shapes, as logged by
/// `forge test -vv --match-contract EthShrincsGasTest`.
contract EthShrincsGasTest is EthShrincsTestBase {
    event Gas(string what, uint256 gasUsed);

    function _gas(address v, bytes memory pk, bytes memory m, bytes memory s) internal returns (uint256 g) {
        bytes memory data = abi.encodeCall(ISigVerifier.verify, (pk, bytes32(m), s));
        g = gasleft();
        (bool ok, bytes memory ret) = v.call(data);
        g -= gasleft();
        require(ok && bytes4(ret) == ISigVerifier.verify.selector, "rejected");
    }

    function test_gas_side_by_side() public {
        ZKNOX_shrincs sha = new ZKNOX_shrincs();
        (bytes memory pk, bytes memory m,, bytes memory s) = EthShrincsVectors.keccak_uxmss4_ctr0();
        emit Gas("ETHSHRINCS stateful, leaf depth 1", _gas(address(verifier), pk, m, s));
        (pk, m,, s) = NobleVectors.noble_uxmss4_ctr0();
        emit Gas("SHRINCS stateful, leaf depth 1", _gas(address(sha), pk, m, s));
        (pk, m,, s) = EthShrincsVectors.keccak_stateless_hash32();
        emit Gas("ETHSHRINCS stateless", _gas(address(verifier), pk, m, s));
        (pk, m,, s) = NobleVectors.noble_stateless_hash32();
        emit Gas("SHRINCS stateless", _gas(address(sha), pk, m, s));
    }

    function test_gas_ethshrincs_vectors() public {
        (bytes memory pk, bytes memory m,, bytes memory s) = EthShrincsVectors.keccak_uxmss4_ctr4();
        emit Gas("ETHSHRINCS uxmss4 ctr4", _gas(address(verifier), pk, m, s));
        (pk, m,, s) = EthShrincsVectors.keccak_bxmss10_ctr777();
        emit Gas("ETHSHRINCS bxmss10 ctr777", _gas(address(verifier), pk, m, s));
        (pk, m,, s) = EthShrincsVectors.keccak_uxmss255_ctr100();
        emit Gas("ETHSHRINCS uxmss255 ctr100", _gas(address(verifier), pk, m, s));
        (pk, m,, s) = EthShrincsVectors.keccak_uxmss255_ctr255();
        emit Gas("ETHSHRINCS uxmss255 ctr255", _gas(address(verifier), pk, m, s));
    }
}
