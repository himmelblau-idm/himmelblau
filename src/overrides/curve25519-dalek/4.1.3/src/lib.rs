pub use curve25519_dalek::*;

#[cfg(feature = "digest")]
pub use digest;

#[cfg(feature = "digest")]
pub mod scalar {
    use curve25519_dalek::scalar::Scalar as UpstreamScalar;
    pub use curve25519_dalek::scalar::*;

    /// A scalar backed by 5.x arithmetic with support for 4.x digest callers.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct Scalar(UpstreamScalar);

    impl Scalar {
        pub fn from_bytes_mod_order(bytes: [u8; 32]) -> Self {
            Self(UpstreamScalar::from_bytes_mod_order(bytes))
        }

        pub fn from_bytes_mod_order_wide(bytes: &[u8; 64]) -> Self {
            Self(UpstreamScalar::from_bytes_mod_order_wide(bytes))
        }

        pub fn from_canonical_bytes(bytes: [u8; 32]) -> subtle::CtOption<Self> {
            UpstreamScalar::from_canonical_bytes(bytes).map(Self)
        }

        #[cfg(feature = "legacy_compatibility")]
        pub const fn from_bits(bytes: [u8; 32]) -> Self {
            Self(UpstreamScalar::from_bits(bytes))
        }

        pub fn from_hash<D>(hash: D) -> Self
        where
            D: digest::Digest<OutputSize = digest::generic_array::typenum::U64>,
        {
            // Keep the 0.10 digest boundary; reduction uses only the fixed backend.
            Self::from_bytes_mod_order_wide(&hash.finalize().into())
        }
    }

    impl core::ops::Deref for Scalar {
        type Target = UpstreamScalar;

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl core::ops::DerefMut for Scalar {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }

    impl core::ops::Add for Scalar {
        type Output = Self;

        fn add(self, rhs: Self) -> Self {
            Self(self.0 + rhs.0)
        }
    }

    impl core::ops::Mul for Scalar {
        type Output = Self;

        fn mul(self, rhs: Self) -> Self {
            Self(self.0 * rhs.0)
        }
    }
}
