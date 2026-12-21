use crate::helpers;
use crate::Error;
use crate::Q;
#[cfg(feature = "default-rng")]
use rand_core::OsRng;
use rand_core::{CryptoRng, CryptoRngCore, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The `KeyGen` trait is implemented by the algorithm type of each security parameter set
/// (for example [`crate::MlDsa44`]).
pub trait KeyGen {
    /// An expanded public key containing precomputed elements to increase (repeated)
    /// verify performance. Derived from the public key.
    type PublicKey;

    /// An expanded private key containing precomputed elements to increase (repeated)
    /// signing performance. Derived from the private key.
    type PrivateKey;

    /// Generates a public and private key pair specific to this security parameter set.
    /// This function utilizes the **provided** random number generator. Within one attempt,
    /// key generation avoids branches on secret data. Sampling `s_1` and `s_2` in FIPS 204
    /// `ExpandS` (Algorithm 33) may repeat. The provided random number generator and `rho`
    /// (stored in the public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails.
    fn try_keygen_with_rng(
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self::PublicKey, Self::PrivateKey), Error>;
    /// Generates a public and private key pair specific to this security parameter set.
    /// This function utilizes the **OS default** random number generator. Within one attempt,
    /// key generation avoids branches on secret data. Sampling `s_1` and `s_2` in FIPS 204
    /// `ExpandS` (Algorithm 33) may repeat. The OS random number generator and `rho` (stored
    /// in the public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails.
    #[cfg(feature = "default-rng")]
    fn try_keygen() -> Result<(Self::PublicKey, Self::PrivateKey), Error> {
        Self::try_keygen_with_rng(&mut OsRng)
    }
    /// Generates a public and private key pair specific to this security parameter set
    /// based on a provided seed. <br>
    /// Within one attempt, key generation avoids branches on secret data. Sampling `s_1` and
    /// `s_2` in FIPS 204 `ExpandS` (Algorithm 33) may repeat. `rho`, stored in the public key,
    /// is not treated as secret.
    #[must_use]
    fn keygen_from_seed(xi: &[u8; 32]) -> (Self::PublicKey, Self::PrivateKey);
}

/// The Signer trait is implemented for the `PrivateKey` struct on each of the security parameter sets.
pub trait Signer {
    /// The signature is specific to the chosen security parameter set, e.g., ml-dsa-44, ml-dsa-65 or ml-dsa-87
    type Signature;
    /// The public key that corresponds to the private/secret key
    type PublicKey;

    /// Attempt to sign the given message, returning a digital signature on success, or an error if
    /// something went wrong. This function utilizes the **OS default** random number generator.
    /// Within one attempt, signing avoids branches on secret data. The rejection loop in
    /// FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat, so the number of attempts is
    /// not constant. The OS random number generator and `rho` (stored in the public key) are
    /// not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails, [`Error::CtxTooLong`]
    /// when `ctx` is longer than 255 bytes, or [`Error::TooManyAttempts`] when signing exceeds the
    /// FIPS 204 Appendix C limit of 814 attempts (only a malformed private key reaches this).
    ///
    #[cfg(feature = "default-rng")]
    fn try_sign(&self, message: &[u8], ctx: &[u8]) -> Result<Self::Signature, Error> {
        self.try_sign_with_rng(&mut OsRng, message, ctx)
    }
    /// Attempt to sign the given message, returning a digital signature on success, or an error if
    /// something went wrong. This function utilizes the **provided** random number generator.
    /// Within one attempt, signing avoids branches on secret data. The rejection loop in
    /// FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat, so the number of attempts is
    /// not constant. The provided random number generator and `rho` (stored in the public key)
    /// are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails, [`Error::CtxTooLong`]
    /// when `ctx` is longer than 255 bytes, or [`Error::TooManyAttempts`] when signing exceeds the
    /// FIPS 204 Appendix C limit of 814 attempts (only a malformed private key reaches this).
    fn try_sign_with_rng(
        &self,
        rng: &mut impl CryptoRngCore,
        message: &[u8],
        ctx: &[u8],
    ) -> Result<Self::Signature, Error>;
    /// Attempt to sign the given message, returning a digital signature on success, or an error if
    /// something went wrong. The 32-byte `seed` is used directly as the per-signature randomness
    /// `rnd` (FIPS 204 Algorithm 2): an all-zero seed selects the deterministic variant, while any
    /// other value supplies caller-chosen hedging randomness. It is not a private-key seed.
    /// Within one attempt, signing avoids branches on secret data. The rejection loop in
    /// FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat, so the number of attempts is
    /// not constant. `rho`, stored in the public key, is not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::CtxTooLong`] when `ctx` is longer than 255 bytes, or
    /// [`Error::TooManyAttempts`] when signing exceeds the FIPS 204 Appendix C limit of 814
    /// attempts (only a malformed private key reaches this).
    fn try_sign_with_seed(
        &self,
        seed: &[u8; 32],
        message: &[u8],
        ctx: &[u8],
    ) -> Result<Self::Signature, Error> {
        self.try_sign_with_rng(&mut DummyRng { data: *seed }, message, ctx)
    }
    /// Attempt to sign a precomputed digest, returning a HashML-DSA signature on success, or an
    /// error if something went wrong. `hash` is `PH(M)` and `hash_oid` is the DER encoding of that
    /// pre-hash, including the tag and length. [`crate::pre_hash`] provides the NIST CSOR encodings,
    /// and for those `hash` must be the whole digest. This function does not hash `hash` again.
    /// It utilizes the **default OS** random number generator. Within one attempt, signing avoids
    /// branches on secret data. The rejection loop in FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`,
    /// may repeat, so the number of attempts is not constant. The OS random number generator and
    /// `rho` (stored in the public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails, [`Error::CtxTooLong`]
    /// when `ctx` is longer than 255 bytes, [`Error::InvalidPreHashOid`] when `hash_oid` is empty
    /// or not a DER-encoded OID, [`Error::InvalidPreHashDigest`] when `hash` is not the output
    /// length of a [`crate::pre_hash`] OID or is longer than 1024 bytes, or
    /// [`Error::TooManyAttempts`] when signing exceeds its attempt limit.
    #[cfg(feature = "default-rng")]
    fn try_hash_sign(
        &self,
        hash: &[u8],
        ctx: &[u8],
        hash_oid: &[u8],
    ) -> Result<Self::Signature, Error> {
        self.try_hash_sign_with_rng(&mut OsRng, hash, ctx, hash_oid)
    }
    /// Attempt to sign a precomputed digest, returning a HashML-DSA signature on success, or an
    /// error if something went wrong. `hash` is `PH(M)` and `hash_oid` is the DER encoding of that
    /// pre-hash, including the tag and length. [`crate::pre_hash`] provides the NIST CSOR encodings,
    /// and for those `hash` must be the whole digest. This function does not hash `hash` again.
    /// It utilizes the **provided** random number generator. Within one attempt, signing avoids
    /// branches on secret data. The rejection loop in FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`,
    /// may repeat, so the number of attempts is not constant. The provided random number generator
    /// and `rho` (stored in the public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails, [`Error::CtxTooLong`]
    /// when `ctx` is longer than 255 bytes, [`Error::InvalidPreHashOid`] when `hash_oid` is empty
    /// or not a DER-encoded OID, [`Error::InvalidPreHashDigest`] when `hash` is not the output
    /// length of a [`crate::pre_hash`] OID or is longer than 1024 bytes, or
    /// [`Error::TooManyAttempts`] when signing exceeds its attempt limit.
    fn try_hash_sign_with_rng(
        &self,
        rng: &mut impl CryptoRngCore,
        hash: &[u8],
        ctx: &[u8],
        hash_oid: &[u8],
    ) -> Result<Self::Signature, Error>;
    /// Attempt to sign a precomputed digest, returning a HashML-DSA signature on success, or an
    /// error if something went wrong. `hash` is `PH(M)` and `hash_oid` is the DER encoding of that
    /// pre-hash, including the tag and length. [`crate::pre_hash`] provides the NIST CSOR encodings,
    /// and for those `hash` must be the whole digest. This function does not hash `hash` again.
    /// The 32-byte `seed` is used directly as the per-signature randomness `rnd`: an all-zero seed
    /// selects the deterministic variant, while any other value supplies caller-chosen hedging
    /// randomness. It is not a private-key seed.
    /// Within one attempt, signing avoids branches on secret data. The rejection loop in FIPS 204
    /// Algorithm 7, `ML-DSA.Sign_internal`, may repeat, so the number of attempts is not constant.
    /// `rho`, stored in the public key, is not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::CtxTooLong`] when `ctx` is longer than 255 bytes,
    /// [`Error::InvalidPreHashOid`] when `hash_oid` is empty or not a DER-encoded OID,
    /// [`Error::InvalidPreHashDigest`] when `hash` is not the output length of a
    /// [`crate::pre_hash`] OID or is longer than 1024 bytes, or [`Error::TooManyAttempts`] when
    /// signing exceeds its attempt limit.
    fn try_hash_sign_with_seed(
        &self,
        seed: &[u8; 32],
        hash: &[u8],
        ctx: &[u8],
        hash_oid: &[u8],
    ) -> Result<Self::Signature, Error> {
        self.try_hash_sign_with_rng(&mut DummyRng { data: *seed }, hash, ctx, hash_oid)
    }
    /// Retrieves the public key associated with this private/secret key
    #[must_use]
    fn get_public_key(&self) -> Self::PublicKey;
}

// This is for the deterministic signing functions; will be refactored more nicely
// It holds a copy of the signing seed rnd, so it wipes itself on drop (FIPS 204 §3.6.3).
#[derive(Zeroize, ZeroizeOnDrop)]
struct DummyRng {
    data: [u8; 32],
}

impl RngCore for DummyRng {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }

    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }

    fn fill_bytes(&mut self, _out: &mut [u8]) {
        unimplemented!()
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        out.copy_from_slice(&self.data);
        Ok(())
    }
}

impl CryptoRng for DummyRng {}

/// The Verifier trait is implemented for `PublicKey` on each of the security parameter sets.
pub trait Verifier {
    /// The signature is specific to the chosen security parameter set, e.g., ml-dsa-44, ml-dsa-65
    /// or ml-dsa-87
    type Signature;

    /// Verifies a digital signature on a message with respect to a `PublicKey`. As this function
    /// operates on purely public data, it does not provide constant-time assurances.
    #[must_use]
    fn verify(&self, message: &[u8], signature: &Self::Signature, ctx: &[u8]) -> bool;

    /// Verifies a HashML-DSA signature over a precomputed digest. `hash` is `PH(M)` and `hash_oid`
    /// is the DER encoding of that pre-hash, including the tag and length; see [`crate::pre_hash`].
    /// The caller must supply the same digest and OID that were signed. As this function operates on
    /// purely public data, it does not provide constant-time assurances. Returns `false` when `ctx`
    /// is longer than 255 bytes, `hash_oid` is not a DER-encoded OID, `hash` is not the output length
    /// of a [`crate::pre_hash`] OID or is longer than 1024 bytes, or the signature does not verify.
    #[must_use]
    fn hash_verify(
        &self,
        hash: &[u8],
        signature: &Self::Signature,
        ctx: &[u8],
        hash_oid: &[u8],
    ) -> bool;
}

/// The `SerDes` trait provides for validated serialization and deserialization of fixed- and correctly-size elements.
///
/// Note that FIPS 204 (section 3.6.2) specifies only exact length checks for the public key and signature, which the
/// fixed-size byte arrays enforce. Nonetheless, a `Result()` is returned during all deserialization operations to
/// preserve the ability to add future checks (and for symmetry across structures). Private key deserialization also
/// rejects a key whose `s1` or `s2` has a coefficient outside `[−η, η]`, which a malformed key can encode
/// (FIPS 204 section 7.2). Public key deserialization catches over-sized coefficients (for early detection).
pub trait SerDes {
    /// The fixed-size byte array to be serialized or deserialized
    type ByteArray;

    /// Produces a byte array of fixed-size specific to the struct being serialized.
    ///
    /// Encoding undoes the cached transform. Encode a key once when the bytes are
    /// needed, and verify from the `PublicKey` rather than serializing it on each verify.
    fn into_bytes(self) -> Self::ByteArray;

    /// Consumes a byte array of fixed-size specific to the struct being deserialized; performs validation.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPublicKey`] or [`Error::InvalidPrivateKey`] on malformed input.
    fn try_from_bytes(ba: &Self::ByteArray) -> Result<Self, Error>
    where
        Self: Sized;
}

/// Parameters of a FIPS 204 ML-DSA parameter set.
///
/// This trait is sealed and implemented only by [`MlDsa44ParameterSet`](crate::MlDsa44ParameterSet),
/// [`MlDsa65ParameterSet`](crate::MlDsa65ParameterSet) and
/// [`MlDsa87ParameterSet`](crate::MlDsa87ParameterSet). Use it as a bound for code generic over
/// [`MlDsa<P>`](crate::MlDsa), [`PublicKey<P>`](crate::PublicKey) or
/// [`PrivateKey<P>`](crate::PrivateKey).
///
/// The documented constants are the public FIPS 204 parameter values; the remaining items are
/// implementation details.
pub trait ParameterSet: sealed::Sealed {
    /// Number of nonzero values in the polynomial c
    const TAU: i32;
    /// Collision strength of `c_tilde`, in bytes (lambda / 4 in the spec)
    const LAMBDA: usize;
    /// Error size bound for y
    const GAMMA1: i32;
    /// Low-order rounding range
    const GAMMA2: i32;
    /// Number of rows in the A matrix
    const K: usize;
    /// Number of columns in the A matrix
    const L: usize;
    /// Private key range
    const ETA: i32;
    /// Max number of true values in the hint
    const OMEGA: i32;
    /// Private (secret) key length in bytes.
    const SK_LEN: usize;
    /// Public key length in bytes.
    const PK_LEN: usize;
    /// Signature length in bytes.
    const SIG_LEN: usize;

    // -
    /// Beta = Tau * Eta
    #[doc(hidden)]
    const BETA: i32 = Self::TAU * Self::ETA;
    #[doc(hidden)]
    const LAMBDA_DIV4: usize = Self::LAMBDA / 4;
    #[doc(hidden)]
    const W1_LEN: usize = 32 * Self::K * helpers::bit_length((Q - 1) / (2 * Self::GAMMA2) - 1);
    #[doc(hidden)]
    const CTEST: bool = false; // When true, the logic goes into CT test mode

    // ---- types -----
    #[doc(hidden)]
    type PrivateKey;
    #[doc(hidden)]
    type PublicKey;
    #[doc(hidden)]
    type Signature;
    #[doc(hidden)]
    type PrivateKeyEncoded;
    #[doc(hidden)]
    type PublicKeyEncoded;

    // ---- fn -----
    /// # Algorithm: 1 `ML-DSA.KeyGen()` on page 17.
    /// Generates a public-private key pair.
    ///
    /// **Input**: `rng` a cryptographically-secure random number generator. <br>
    /// **Output**: Public key, `pk ∈ B^{32+32·k·(bitlen(q−1)−d)}`, and
    ///             private key, `sk ∈ B^{32+32+64+32·((ℓ+k)·bitlen(2·η)+d·k)}`
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails.
    #[doc(hidden)]
    fn key_gen(rng: &mut impl CryptoRngCore) -> Result<(Self::PublicKey, Self::PrivateKey), Error>;
    /// # Algorithm: 6 `ML-DSA.KeyGen_internal()` on page 15.
    /// Generates a public-private key pair.
    ///
    /// **Input**: `xi` a seed. <br>
    /// **Output**: Public key, `pk ∈ B^{32+32·k·(bitlen(q−1)−d)}`, and
    ///             private key, `sk ∈ B^{32+32+64+32·((ℓ+k)·bitlen(2·η)+d·k)}`
    #[doc(hidden)]
    fn key_gen_internal(xi: &[u8; 32]) -> (Self::PublicKey, Self::PrivateKey);
    /// # Algorithm 7: ML-DSA.Sign_internal(𝑠𝑘, 𝑀 ′ , 𝑟𝑛𝑑) on page 25, from step 7 on.
    /// Deterministic algorithm to generate a signature for a formatted message 𝑀 ′, given its
    /// message representative `mu = H(BytesToBits(tr)||M', 64)`.
    ///
    /// **Input**:  Private key 𝑠𝑘, message representative `mu`, and
    ///             per message randomness or dummy variable rnd ∈ 𝔹^{32}. <br>
    /// **Output**: Signature 𝜎 ∈ 𝔹^{𝜆/4+ℓ⋅32⋅(1+bitlen(𝛾1−1))+𝜔+𝑘}.
    ///
    /// # Errors
    /// Returns [`Error::TooManyAttempts`] after the FIPS 204 Appendix C limit of 814 rejected
    /// attempts.
    // Note the caller assembles M' and passes the message representative µ,
    // so that pure, pre-hash, internal and external-µ signing all share this function.
    // Further, a deserialized private key struct has a variety of pre-computed
    // elements ready-to-go.
    #[doc(hidden)]
    fn sign_internal(
        esk: &Self::PrivateKey,
        mu: &[u8; 64],
        rnd: &[u8; 32],
    ) -> Result<Self::Signature, Error>;
    /// # Algorithm 8: ML-DSA.Verify_internal(𝑝𝑘, 𝑀′, 𝜎) on page 27, from step 8 on.
    /// Internal function to verify a signature 𝜎 for a formatted message 𝑀′, given its message
    /// representative `mu = H(BytesToBits(tr)||M', 64)`.
    ///
    /// **Input**:  Public key 𝑝𝑘, message representative `mu`,
    ///             Signature 𝜎 ∈ 𝔹^{𝜆/4+ℓ⋅32⋅(1+bitlen(𝛾1 −1))+𝜔+𝑘}. <br>
    /// **Output**: Boolean
    // Note the caller assembles M' and passes the message representative µ,
    // so that pure, pre-hash, internal and external-µ verification all share this function.
    // Further, a deserialized public key struct has a variety of pre-computed
    // elements ready-to-go.
    #[doc(hidden)]
    fn verify_internal(epk: &Self::PublicKey, mu: &[u8; 64], sig: &Self::Signature) -> bool;
    /// The `tr` value cached in the private key (the hash of the public key), needed to form
    /// the message representative µ in `Signer`.
    #[doc(hidden)]
    fn private_key_tr(sk: &Self::PrivateKey) -> &[u8; 64];
    /// The `tr` value cached in the public key (the hash of the public key), needed to form
    /// the message representative µ in `Verifier`.
    #[doc(hidden)]
    fn public_key_tr(pk: &Self::PublicKey) -> &[u8; 64];
    /// Expand the private/secret key by pre-calculating some constants used in the signing process.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPrivateKey`] on a malformed private key.
    #[doc(hidden)]
    fn expand_private(sk: &Self::PrivateKeyEncoded) -> Result<Self::PrivateKey, Error>;
    /// Expand the public key by pre-calculating some constants used in the verification process.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPublicKey`] on a malformed public key.
    #[doc(hidden)]
    fn expand_public(pk: &Self::PublicKeyEncoded) -> Result<Self::PublicKey, Error>;
    #[doc(hidden)]
    fn public_try_from(v: &[u8]) -> Result<Self::PublicKey, Error>;
    #[doc(hidden)]
    fn private_try_from(v: &[u8]) -> Result<Self::PrivateKey, Error>;
    /// Encodes a private key struct into its byte array representation
    #[doc(hidden)]
    fn encode_private(sk: &Self::PrivateKey) -> Self::PrivateKeyEncoded;
    /// Encodes a public key struct into its byte array representation
    #[doc(hidden)]
    fn encode_public(pk: &Self::PublicKey) -> Self::PublicKeyEncoded;
    /// Retrieves the public key associated with this private/secret key
    #[doc(hidden)]
    fn private_to_public_key(sk: &Self::PrivateKey) -> Self::PublicKey;
}

mod sealed {
    /// Prevents downstream implementations of [`super::ParameterSet`].
    pub trait Sealed {}
}

impl sealed::Sealed for crate::MlDsa44ParameterSet {}
impl sealed::Sealed for crate::MlDsa65ParameterSet {}
impl sealed::Sealed for crate::MlDsa87ParameterSet {}
