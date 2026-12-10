// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.0;

import "forge-std/Test.sol";
import "../src/mayo/Params.sol";
import "../src/mayo/Utils.sol";
import "../src/mayo/Mayo.sol";
import "../src/mayo/Mayo_nay.sol";
import "../src/wotsPlus/wotsPlus.sol";

contract UtilsHarness is Utils {
    constructor(Params.MayoParams memory _params) Utils(_params) {}

    /// @dev Calls `reduce` with `calldatasize() > input.length` and checks that
    ///      a subsequent memory allocation is not corrupted by OOB writes.
    function checkReduceMemorySafety(
        bytes calldata input,
        uint prime
    ) external pure returns (bytes memory out, bytes32 canaryVal) {
        out = reduce(input, prime);
        bytes memory canary = new bytes(32);
        for (uint i = 0; i < 32; i++) {
            canary[i] = 0xaa;
        }
        assembly ("memory-safe") {
            canaryVal := mload(add(canary, 0x20))
        }
    }
}

contract PqcSecurityRegressionTest is Test {
    Params parameters;
    Params.MayoParams _params;
    UtilsHarness utilsHarness;
    Mayo mayo;
    Mayo_nay mayoNay;

    function setUp() public {
        parameters = new Params();
        _params = parameters.getParams();
        utilsHarness = new UtilsHarness(_params);
        mayo = new Mayo(_params);
        mayoNay = new Mayo_nay(_params);
    }

    function testReduceNoOobWrite() public view {
        bytes memory input = hex"2021222324";
        (bytes memory out, bytes32 canaryVal) = utilsHarness.checkReduceMemorySafety(input, 31);
        assertEq(out, hex"0102030405");
        assertEq(canaryVal, bytes32(0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa));
    }

    function testMayoKeygenSignVerifyAndMalleability() public {
        Params.MayoParams memory params = _params;
        bytes memory message = "hello";
        (bytes memory pk, bytes memory sk) = mayo.keygen(params, "seed");
        bytes memory sig = mayo.sign(params, message, sk, "seed");

        assertTrue(mayo.verify(params, message, pk, sig), "valid signature must verify");

        // Malleability check 1: add prime (31) to a signature field element
        bytes memory malleableSig = new bytes(sig.length);
        for (uint i = 0; i < sig.length; i++) {
            malleableSig[i] = sig[i];
        }
        malleableSig[params.seed_bytes] = bytes1(uint8(sig[params.seed_bytes]) + uint8(params.prime));
        assertFalse(mayo.verify(params, message, pk, malleableSig), "non-canonical sig element must fail");

        // Malleability check 2: append trailing byte
        bytes memory extendedSig = abi.encodePacked(sig, bytes1(0x00));
        assertFalse(mayo.verify(params, message, pk, extendedSig), "extended sig length must fail");

        // Mayo_nay must also reject non-canonical sig elements and OOB rowIndex
        mayoNay.commit(message, pk, malleableSig);
        assertFalse(mayoNay.verifyNay(params, message, pk, malleableSig, 0), "naysayer must reject non-canonical sig");

        mayoNay.commit(message, pk, sig);
        assertFalse(mayoNay.verifyNay(params, message, pk, sig, params.m), "naysayer must reject OOB rowIndex");
    }

    function testComputeBilinearPartDoublesDiagonal() public view {
        Params.MayoParams memory par = _params;
        // Build a minimal P1 with P1[0,0] = [1, 0, ...] and oil_space = [1, 0, ...]
        bytes memory P1 = new bytes(par.p1_bytes);
        P1[0] = bytes1(uint8(1));
        bytes memory oilSpace = new bytes(par.oil_space_bytes);
        oilSpace[0] = bytes1(uint8(1));
        bytes memory bilinear = new bytes(par.m * (par.n - par.o) * par.o);

        bilinear = mayo.compute_bilinear_part(par, P1, oilSpace, bilinear);
        // Entry (0, 0) in (P1 + P1^T) * O should be 2 * 1 * 1 = 2 (mod 31)
        assertEq(uint8(bilinear[0]), 2);
    }

    function testWotsPlusRejectsOutOfRangeDigitAndMalleableLength() public {
        WotsPlus wots = new WotsPlus();
        uint16 w = 4;
        wots.setW(w);

        uint256 l1 = 128;
        uint256 l2 = wots.logN(l1 * (w - 1), w);
        uint256 l = l1 + l2;

        bytes32[] memory r = new bytes32[](w - 1);
        for (uint i = 0; i < w - 1; i++) {
            r[i] = keccak256(abi.encodePacked("r", i));
        }
        uint256 k = 42;

        bytes32[] memory sk = new bytes32[](l);
        bytes32[] memory pk = new bytes32[](l);
        for (uint i = 0; i < l; i++) {
            sk[i] = keccak256(abi.encodePacked("sk", i));
            pk[i] = wots.c(sk[i], w - 1, 0, r, k);
        }
        wots.setPk(keccak256(abi.encodePacked(r, k, pk)));

        // Out-of-range message digit (M[0] == w) must return false, not panic
        bytes32[] memory badM = new bytes32[](l1);
        badM[0] = bytes32(uint256(w));
        bytes32[] memory sigma = new bytes32[](l);
        assertFalse(wots.verify(badM, sigma, pk, r, k), "M[i] >= w must return false");

        // Extra trailing element in sigma must return false
        bytes32[] memory goodM = new bytes32[](l1);
        bytes32[] memory longSigma = new bytes32[](l + 1);
        assertFalse(wots.verify(goodM, longSigma, pk, r, k), "mismatched sigma length must return false");
    }
}
