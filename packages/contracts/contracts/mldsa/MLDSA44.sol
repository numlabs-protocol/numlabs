// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;


/// @title MLDSA44
/// @notice Verification of ML-DSA-44 signatures exactly as specified in NIST FIPS 204
///         (Algorithm 3, ML-DSA.Verify, and Algorithm 8, ML-DSA.Verify_internal).
///         Signatures produced by any conformant implementation (the Numlabs SDK, liboqs,
///         BoringSSL, Go crypto/mldsa and others) verify here without modification.
/// @dev    Coefficients are kept in [0, q) as uint256 words; polynomials are uint256[256]
///         memory arrays so the hot loops can address them directly in assembly.
library MLDSA44 {
    uint256 internal constant Q = 8380417;
    uint256 internal constant TAU = 39;
    uint256 internal constant GAMMA1 = 1 << 17;
    uint256 internal constant GAMMA2 = 95232; // (q - 1) / 88
    uint256 internal constant TWO_GAMMA2 = 190464;
    uint256 internal constant BETA = 78; // tau * eta
    uint256 internal constant OMEGA = 80;
    uint256 internal constant N_INV = 8347681; // 256^-1 mod q

    uint256 internal constant PUBLIC_KEY_BYTES = 1312;
    uint256 internal constant SIGNATURE_BYTES = 2420;

    // zeta^BitRev8(k) mod q for k = 0..255, zeta = 1753, packed as big-endian uint32.
    bytes internal constant ZETAS =
        hex"0000000100495e020039756700396569004f062b0053df73004fe033004f066b0076b1ae00360dd50028edb000207fe4003972830070894a00088192006d3dc8004c72940041e0b40028a3d20066528a004a18a700794034000a52ee006b7d81004e9f1d001a2877002571df001649ee007611bd00492bb7002af6970022d8d50036f72a0030911e0029d13f004926730050685f002010a2003887f70011b2c3000603a4000e2bed0010b72c004a5f35001f9d1500428cd4003177f40020e61200341c1d001ad873007366810049553f003952f60062564a0065ad0500439a1c0053aa5f0030b62200087f38003b0e6d002c83da001c496e00330e2b001c5b70002ee3f100137eb90057a930003ac6ef003fd54c004eb2ea00503ee1007bb175002648b4001ef256001d90a20045a6d4002ae59b0052589c006ef1f5003f72880017510200075d59001187ba0052aca900773e9e000296d8002592ec004cff1200404ce8004aa582001e54e6004f16c1001a7e790003978f004e48170031b859005884cc001b4827005b63d0005d787a0035225e00400c7e006c09d1005bd532006bc4d300258ecb002e534c00097a6c003b8820006d285c002ca4f800337caa0014b2a0005585360028f1860055795d004af67000234a860075e8260078de660005528c007adf59000f6e17005bf3da00459b7e00628b34005dbecb001a9e7b000006d9006257c500574b3c0069a8ef002898380064b5fe007ef8f5002a4e7800120a23000154a80009b7ff00435e8700437ff8005cd5b4004dc04e004728af007f735d000c8d0d000f66d5005a6d800061ab9800185d9600437f310046829800662960004bd5790028de0600465d8d0049b0e30009b434007c0db3005a68b000409ba90064d3d50021762a0065859100246e390048c39b007bc759004f585900392db2002309230012eb6700454df20030c31c002854240013232e007faf80002dbfcb00022a0b007e832c0026587a006b337500095b76006be1cc005e061e0078e00d00628c37003da604004ae53c001f1d68006330bb007361b8005ea06c00671ac700201fc6005ba4ff0060d7720008f201006de02400080e6d0056038e00695688001e6d3e002603bd006a9dfa0007c017006dbfd40074d0bd0063e1e300519573007ab60d002867ba002decd40058018c003f4cf5000b700900427e23003cbd370027333300673957001a4b5d00196926001ef2060011c14e004c76c8003cf42f007fb19a006af66c002e1669003352d6000347600008526000741e78002f6316006f0a110007c0f100776d0b000d1ff000345824000223d40068c559005e8885002faa320023fc65005e69420051e0ed0065adb3002ca5e60079e1fe007b40640035e1dd00433aac00464ade001cfe140073f1ce0010170e0074b6d7";

    /// @notice ML-DSA.Verify(pk, M, sigma, ctx) for the ML-DSA-44 parameter set.
    /// @param shake   Address of a deployed `Shake` contract (SHAKE128 / SHAKE256).
    /// @param pk      1312-byte encoded public key.
    /// @param message Arbitrary message bytes (contracts usually pass a 32-byte digest).
    /// @param ctx     FIPS 204 context string, at most 255 bytes (empty for most uses).
    /// @param sig     2420-byte encoded signature.
    /// @return True when the signature is valid. Malformed inputs return false; nothing reverts.
    function verify(address shake, bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig)
        internal
        view
        returns (bool)
    {
        if (pk.length != PUBLIC_KEY_BYTES || sig.length != SIGNATURE_BYTES || ctx.length > 255) return false;

        // sigDecode: hints first (cheapest rejection), then z with its infinity-norm bound.
        (bool hintsOk, uint256[4] memory hints) = _unpackHints(sig);
        if (!hintsOk) return false;

        uint256[256] memory zetas = _zetas();
        uint256[256][4] memory zHat;
        for (uint256 j = 0; j < 4; j++) {
            if (!_decodeZ(sig, j, zHat[j])) return false;
            _ntt(zHat[j], zetas);
        }

        // c = SampleInBall(c~), in the NTT domain.
        uint256[256] memory cHat = _sampleInBall(shake, sig);
        _ntt(cHat, zetas);

        // mu = H(H(pk, 64) || 0 || |ctx| || ctx || M, 64)
        bytes memory buf = new bytes(64 + 768);
        {
            bytes memory tr = _shake(shake, 1, pk, 64);
            bytes memory mu = _shake(shake, 1, abi.encodePacked(tr, uint8(0), uint8(ctx.length), ctx, message), 64);
            assembly ("memory-safe") {
                mstore(add(buf, 32), mload(add(mu, 32)))
                mstore(add(buf, 64), mload(add(mu, 64)))
            }
        }

        // w'approx = NTT^-1(A * NTT(z) - NTT(c) * NTT(t1 * 2^d)); w1' = UseHint(h, w'approx)
        uint256[256] memory acc;
        uint256[256] memory tmp;
        for (uint256 i = 0; i < 4; i++) {
            _zero(acc);
            for (uint256 j = 0; j < 4; j++) {
                _rejNttPoly(shake, pk, j, i, tmp); // A[i][j] from rho || j || i
                _mulAcc(acc, tmp, zHat[j]);
            }
            _decodeT1(pk, i, tmp);
            _ntt(tmp, zetas);
            _mulSub(acc, tmp, cHat);
            _invNtt(acc, zetas);
            _useHintEncode(acc, hints[i], buf, 64 + 192 * i);
        }

        // c~' = H(mu || w1Encode(w1'), 32) must equal c~.
        bytes memory cTilde = _shake(shake, 1, buf, 32);
        bytes32 expected;
        bytes32 actual;
        assembly ("memory-safe") {
            expected := mload(add(sig, 32))
            actual := mload(add(cTilde, 32))
        }
        return expected == actual;
    }

    // ---------------------------------------------------------------- hashing

    /// @dev SHAKE128 (variant 0) or SHAKE256 (variant 1) of `input`, `outLen` bytes, via `Shake`.
    function _shake(address shake, uint256 variant, bytes memory input, uint256 outLen)
        private
        view
        returns (bytes memory out)
    {
        assembly ("memory-safe") {
            let len := mload(input)
            let p := mload(0x40)
            mstore(p, shl(216, or(shl(32, variant), outLen)))
            mcopy(add(p, 5), add(input, 32), len)
            if iszero(staticcall(gas(), shake, p, add(len, 5), 0, 0)) { revert(0, 0) }
            out := p
            let n := returndatasize()
            mstore(out, n)
            returndatacopy(add(out, 32), 0, n)
            mstore(0x40, and(add(add(out, n), 63), not(31)))
        }
    }

    // ---------------------------------------------------------------- decoding

    function _zetas() private pure returns (uint256[256] memory z) {
        bytes memory packed = ZETAS;
        assembly ("memory-safe") {
            let src := add(packed, 32)
            for { let k := 0 } lt(k, 256) { k := add(k, 1) } {
                mstore(add(z, shl(5, k)), shr(224, mload(add(src, shl(2, k)))))
            }
        }
    }

    /// @dev HintBitUnpack (FIPS 204, Algorithm 21). Each row of h becomes a 256-bit mask.
    function _unpackHints(bytes memory sig) private pure returns (bool ok, uint256[4] memory h) {
        uint256 base = 32 + 2304; // after c~ and z
        uint256 index = 0;
        for (uint256 i = 0; i < 4; i++) {
            uint256 end = uint8(sig[base + OMEGA + i]);
            if (end < index || end > OMEGA) return (false, h);
            uint256 first = index;
            while (index < end) {
                uint256 pos = uint8(sig[base + index]);
                if (index > first && uint8(sig[base + index - 1]) >= pos) return (false, h);
                h[i] |= 1 << pos;
                index++;
            }
        }
        for (uint256 i = index; i < OMEGA; i++) {
            if (uint8(sig[base + i]) != 0) return (false, h);
        }
        return (true, h);
    }

    /// @dev BitUnpack(z_j, gamma1 - 1, gamma1) with the ||z|| < gamma1 - beta check folded in.
    function _decodeZ(bytes memory sig, uint256 j, uint256[256] memory out) private pure returns (bool ok) {
        assembly ("memory-safe") {
            ok := 1
            let src := add(add(sig, 64), mul(j, 576)) // skip length word and c~
            for { let g := 0 } lt(g, 64) { g := add(g, 1) } {
                let p := add(src, mul(g, 9))
                let w := mload(p)
                let v := 0
                for { let b := 0 } lt(b, 9) { b := add(b, 1) } { v := or(v, shl(shl(3, b), byte(b, w))) }
                for { let t := 0 } lt(t, 4) { t := add(t, 1) } {
                    let x := and(shr(mul(18, t), v), 0x3ffff)
                    // |gamma1 - x| < gamma1 - beta  <=>  beta < x < 2 gamma1 - beta
                    if or(iszero(gt(x, 78)), iszero(lt(x, 262066))) { ok := 0 }
                    let coeff := sub(131072, x)
                    if gt(x, 131072) { coeff := sub(add(8380417, 131072), x) }
                    mstore(add(out, shl(5, add(shl(2, g), t))), coeff)
                }
            }
        }
    }

    /// @dev SimpleBitUnpack(t1_i, 2^10 - 1), scaled by 2^d.
    function _decodeT1(bytes memory pk, uint256 i, uint256[256] memory out) private pure {
        assembly ("memory-safe") {
            let src := add(add(pk, 64), mul(i, 320)) // skip length word and rho
            for { let g := 0 } lt(g, 64) { g := add(g, 1) } {
                let w := mload(add(src, mul(g, 5)))
                let v := 0
                for { let b := 0 } lt(b, 5) { b := add(b, 1) } { v := or(v, shl(shl(3, b), byte(b, w))) }
                for { let t := 0 } lt(t, 4) { t := add(t, 1) } {
                    mstore(add(out, shl(5, add(shl(2, g), t))), shl(13, and(shr(mul(10, t), v), 0x3ff)))
                }
            }
        }
    }

    // ---------------------------------------------------------------- sampling

    /// @dev SampleInBall (FIPS 204, Algorithm 29) seeded by c~.
    function _sampleInBall(address shake, bytes memory sig) private view returns (uint256[256] memory c) {
        bytes memory seed = new bytes(32);
        assembly ("memory-safe") { mstore(add(seed, 32), mload(add(sig, 32))) }
        for (uint256 outLen = 136; ; outLen += 136) {
            bytes memory s = _shake(shake, 1, seed, outLen);
            bool done;
            assembly ("memory-safe") {
                for { let k := 0 } lt(k, 256) { k := add(k, 1) } { mstore(add(c, shl(5, k)), 0) }
                let data := add(s, 32)
                let signs := 0
                for { let b := 0 } lt(b, 8) { b := add(b, 1) } { signs := or(signs, shl(shl(3, b), byte(0, mload(add(data, b))))) }
                let pos := 8
                done := 1
                for { let i := 217 } lt(i, 256) { i := add(i, 1) } {
                    let j := 256
                    for { } gt(j, i) { } {
                        if iszero(lt(pos, outLen)) { done := 0 break }
                        j := byte(0, mload(add(data, pos)))
                        pos := add(pos, 1)
                    }
                    if iszero(done) { break }
                    mstore(add(c, shl(5, i)), mload(add(c, shl(5, j))))
                    let sign := and(shr(sub(i, 217), signs), 1)
                    let val := 1
                    if sign { val := 8380416 }
                    mstore(add(c, shl(5, j)), val)
                }
            }
            if (done) return c;
        }
    }

    /// @dev RejNTTPoly (FIPS 204, Algorithm 30): entry A[r][s] of the expanded matrix, already in
    ///      the NTT domain, sampled from SHAKE128(rho || s || r).
    function _rejNttPoly(address shake, bytes memory pk, uint256 s, uint256 r, uint256[256] memory out)
        private
        view
    {
        bytes memory seed = new bytes(34);
        assembly ("memory-safe") {
            mstore(add(seed, 32), mload(add(pk, 32)))
            mstore8(add(seed, 64), s)
            mstore8(add(seed, 65), r)
        }
        for (uint256 outLen = 840; ; outLen += 168) {
            bytes memory stream = _shake(shake, 0, seed, outLen);
            uint256 filled;
            assembly ("memory-safe") {
                let data := add(stream, 32)
                let j := 0
                for { let pos := 0 } and(lt(j, 256), iszero(gt(add(pos, 3), outLen))) { pos := add(pos, 3) } {
                    let w := mload(add(data, pos))
                    let z := or(or(byte(0, w), shl(8, byte(1, w))), shl(16, and(byte(2, w), 0x7f)))
                    if lt(z, 8380417) {
                        mstore(add(out, shl(5, j)), z)
                        j := add(j, 1)
                    }
                }
                filled := j
            }
            if (filled == 256) return;
        }
    }

    // ---------------------------------------------------------------- arithmetic

    function _zero(uint256[256] memory a) private pure {
        assembly ("memory-safe") {
            for { let k := 0 } lt(k, 256) { k := add(k, 1) } { mstore(add(a, shl(5, k)), 0) }
        }
    }

    /// @dev acc += a * b (pointwise, NTT domain)
    function _mulAcc(uint256[256] memory acc, uint256[256] memory a, uint256[256] memory b) private pure {
        assembly ("memory-safe") {
            let q := 8380417
            for { let k := 0 } lt(k, 8192) { k := add(k, 32) } {
                let p := add(acc, k)
                mstore(p, addmod(mload(p), mulmod(mload(add(a, k)), mload(add(b, k)), q), q))
            }
        }
    }

    /// @dev acc -= a * b (pointwise, NTT domain)
    function _mulSub(uint256[256] memory acc, uint256[256] memory a, uint256[256] memory b) private pure {
        assembly ("memory-safe") {
            let q := 8380417
            for { let k := 0 } lt(k, 8192) { k := add(k, 32) } {
                let p := add(acc, k)
                mstore(p, addmod(mload(p), sub(q, mulmod(mload(add(a, k)), mload(add(b, k)), q)), q))
            }
        }
    }

    /// @dev NTT (FIPS 204, Algorithm 41), in place.
    function _ntt(uint256[256] memory w, uint256[256] memory zetas) private pure {
        assembly ("memory-safe") {
            let q := 8380417
            let m := 0
            for { let len := 128 } gt(len, 0) { len := shr(1, len) } {
                let off := shl(5, len)
                for { let start := 0 } lt(start, 256) { start := add(start, shl(1, len)) } {
                    m := add(m, 1)
                    let z := mload(add(zetas, shl(5, m)))
                    let end := add(w, shl(5, add(start, len)))
                    for { let pj := add(w, shl(5, start)) } lt(pj, end) { pj := add(pj, 32) } {
                        let pl := add(pj, off)
                        let t := mulmod(z, mload(pl), q)
                        let a := mload(pj)
                        mstore(pl, addmod(a, sub(q, t), q))
                        mstore(pj, addmod(a, t, q))
                    }
                }
            }
        }
    }

    /// @dev Inverse NTT (FIPS 204, Algorithm 42), in place.
    function _invNtt(uint256[256] memory w, uint256[256] memory zetas) private pure {
        assembly ("memory-safe") {
            let q := 8380417
            let m := 256
            for { let len := 1 } lt(len, 256) { len := shl(1, len) } {
                let off := shl(5, len)
                for { let start := 0 } lt(start, 256) { start := add(start, shl(1, len)) } {
                    m := sub(m, 1)
                    let z := sub(q, mload(add(zetas, shl(5, m))))
                    let end := add(w, shl(5, add(start, len)))
                    for { let pj := add(w, shl(5, start)) } lt(pj, end) { pj := add(pj, 32) } {
                        let pl := add(pj, off)
                        let t := mload(pj)
                        let u := mload(pl)
                        mstore(pj, addmod(t, u, q))
                        mstore(pl, mulmod(z, addmod(t, sub(q, u), q), q))
                    }
                }
            }
            for { let k := 0 } lt(k, 8192) { k := add(k, 32) } {
                let p := add(w, k)
                mstore(p, mulmod(mload(p), 8347681, q))
            }
        }
    }

    // ---------------------------------------------------------------- hints

    /// @dev UseHint (FIPS 204, Algorithm 40) on every coefficient, then w1Encode
    ///      (6 bits per coefficient) into `buf` at byte offset `at`.
    function _useHintEncode(uint256[256] memory w, uint256 hint, bytes memory buf, uint256 at) private pure {
        assembly ("memory-safe") {
            let dst := add(add(buf, 32), at)
            for { let g := 0 } lt(g, 64) { g := add(g, 1) } {
                let packed := 0
                for { let t := 0 } lt(t, 4) { t := add(t, 1) } {
                    let idx := add(shl(2, g), t)
                    let r := mload(add(w, shl(5, idx)))
                    // Decompose: r0 = r mod+- 2*gamma2 (centered), r1 = (r - r0) / (2*gamma2)
                    let r0 := mod(r, 190464)
                    let r0Pos := 1 // sign of r0 after centering: 1 means r0 > 0
                    let r0Abs := r0
                    if gt(r0, 95232) { r0Abs := sub(190464, r0) r0Pos := 0 }
                    if iszero(r0) { r0Pos := 0 }
                    let r1 := 0
                    // r - r0 (with r0 centered) as an unsigned quantity
                    let diff := sub(r, r0)
                    if iszero(r0Pos) { if r0Abs { diff := add(r, r0Abs) } }
                    switch eq(diff, 8380416)
                    case 1 {
                        // r1 = 0 and r0 := r0 - 1, which is <= 0 here
                        r1 := 0
                        r0Pos := 0
                    }
                    default { r1 := div(diff, 190464) }
                    if and(shr(idx, hint), 1) {
                        switch r0Pos
                        case 1 { r1 := mod(add(r1, 1), 44) }
                        default { r1 := mod(add(r1, 43), 44) }
                    }
                    packed := or(packed, shl(mul(6, t), r1))
                }
                let p := add(dst, mul(g, 3))
                mstore8(p, and(packed, 0xff))
                mstore8(add(p, 1), and(shr(8, packed), 0xff))
                mstore8(add(p, 2), and(shr(16, packed), 0xff))
            }
        }
    }
}
