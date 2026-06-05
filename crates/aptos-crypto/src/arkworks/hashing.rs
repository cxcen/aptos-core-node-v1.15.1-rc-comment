// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 为椭圆曲线仿射点提供一个 "unsafe" hash-to-curve 实现。
//! 这里的 "unsafe" 指密码学边界：该实现不是 RFC 9380 的完整常数时间 map-to-curve。

use ark_ec::AffineRepr;
use digest::Digest;

/// 迭代行为和失败概率：
///
/// 根据 Hasse 定理，椭圆曲线阶大约等于底层域 Fq 的阶。每个 x 坐标
/// 要么对应两个曲线点 `(x, y)` 和 `(x, -y)`，要么不对应任何点。
///
/// 因此，在输入均匀随机且哈希函数近似随机预言机的假设下，本算法每轮大约有
/// 50% 概率产生有效点。由此，该函数对随机输入失败的概率约为 1/2^256。
///
/// 注意：该算法是概率性的，并且可能受到侧信道攻击影响。更多背景见
/// 下列论文中的 `MapToGroup`：
/// Boneh, D., Lynn, B., & Shacham, H. (2004). "Short Signatures from the Weil Pairing."
/// Journal of Cryptology, 17, 297–319. DOI: 10.1007/s00145-004-0314-9.
/// <https://doi.org/10.1007/s00145-004-0314-9>
///
/// RFC 9380 参考：<https://www.rfc-editor.org/rfc/rfc9380.html>
pub fn unsafe_hash_to_affine<P: AffineRepr>(msg: &[u8], dst: &[u8]) -> P {
    let dst_len = u8::try_from(dst.len())
        .expect("DST is too long; its length must be <= 255, as in RFC 9380 (Section 5.3.1)");

    let mut buf = Vec::with_capacity(msg.len() + dst.len() + 1);
    buf.extend_from_slice(msg);
    buf.extend_from_slice(dst);
    buf.push(dst_len);
    buf.push(0); // counter 占位符。

    for ctr in 0..=u8::MAX {
        *buf.last_mut()
            .expect("Could not access last byte of buffer") = ctr;

        let hashed = sha3::Sha3_512::digest(&buf);

        // `from_random_bytes()` 会先尝试构造 x 坐标，再由它构造 y 坐标，见：
        // https://github.com/arkworks-rs/algebra/blob/c1f4f5665504154a9de2345f464b0b3da72c28ec/ec/src/models/short_weierstrass/affine.rs#L264
        if let Some(p) = P::from_random_bytes(&hashed) {
            return p.mul_by_cofactor(); // 确保 `p` 落在素数阶子群中。
        }
    }

    panic!("Failed to hash to affine group element");
}

#[cfg(test)]
mod test_hash_to_affine {
    use super::*;
    use ark_ec::short_weierstrass;

    // 此测试限制为 short Weierstrass curves，因为需要调用
    // `is_on_curve()` 和 `is_in_correct_subgroup_assuming_on_curve()`。
    fn test_point_validity<C>()
    where
        C: short_weierstrass::SWCurveConfig,
    {
        let msg = b"point validity test";
        let dst = b"domain";

        let p: short_weierstrass::Affine<C> = unsafe_hash_to_affine(msg, dst);

        assert!(p.is_on_curve(), "Point is not on the curve");
        assert!(
            p.is_in_correct_subgroup_assuming_on_curve(),
            "Point is not in the correct subgroup"
        );
    }

    fn test_determinism<P: AffineRepr>() {
        let msg = b"hello world";
        let dst = b"my-domain-separator";

        let p1: P = unsafe_hash_to_affine(msg, dst);
        let p2: P = unsafe_hash_to_affine(msg, dst);

        assert_eq!(p1, p2);
    }

    fn test_domain_separation<P: AffineRepr>() {
        let msg = b"hello world";
        let p1: P = unsafe_hash_to_affine(msg, b"dst-1");
        let p2: P = unsafe_hash_to_affine(msg, b"dst-2");

        assert_ne!(p1, p2);
    }

    fn test_message_sensitivity<P: AffineRepr>() {
        let dst = b"test-domain";
        let p1: P = unsafe_hash_to_affine(b"abc", dst);
        let p2: P = unsafe_hash_to_affine(b"abd", dst);

        assert_ne!(p1, p2);
    }

    #[test]
    fn bn254_tests() {
        use ark_bn254::G1Affine;

        test_point_validity::<ark_bn254::g1::Config>();
        test_determinism::<G1Affine>();
        test_domain_separation::<G1Affine>();
        test_message_sensitivity::<G1Affine>();
    }

    #[test]
    fn bls12_381_tests() {
        use ark_bls12_381::G1Affine;

        test_point_validity::<ark_bls12_381::g1::Config>();
        test_determinism::<G1Affine>();
        test_domain_separation::<G1Affine>();
        test_message_sensitivity::<G1Affine>();
    }
}
