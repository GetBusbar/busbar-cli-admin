//! TLS: Engine's crypto provider and policy (owner ruling, 4 Dec 2026).
//!
//! The CLI's TLS is rustls on AWS-LC (aws-lc-rs), as Engine's is; ring is in no build (it has no
//! ML-KEM). The default build is Engine's software policy; the `fips` feature builds AWS-LC FIPS in
//! FIPS mode with only approved suites and groups, as Engine's FIPS backend does. Both offer hybrid
//! post-quantum key exchange first, in Engine's order (the same list as Engine's
//! `busbar-crypto-backend` `tls_provider()` and the FIPS backend's; keep the three in step):
//!
//! - default: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, then X25519, P-256, P-384, P-521
//! - `fips`: SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519MLKEM768, then P-384, P-256
//!
//! reqwest is built with no provider of its own (`rustls-tls-native-roots-no-provider`): it builds
//! every TLS config from the process provider, which [`install`] makes this one.

#[cfg(all(feature = "fips", feature = "non-fips"))]
compile_error!(
    "features `fips` and `non-fips` are mutually exclusive: build FIPS with `--no-default-features --features fips` so non-FIPS TLS policy is not enabled alongside AWS-LC FIPS"
);

#[cfg(not(any(feature = "fips", feature = "non-fips")))]
compile_error!(
    "enable exactly one TLS crypto backend feature: default `non-fips`, or `--no-default-features --features fips`"
);

#[cfg(any(feature = "fips", feature = "non-fips"))]
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{NamedGroup, PeerMisbehaved, ProtocolVersion};

/// The rustls provider: AWS-LC's, with the post-quantum hybrids first and the classical groups
/// after them as the fallback.
///
/// X25519MLKEM768 first is the most compatible hybrid: almost every PQ-capable server takes its key
/// share with no HelloRetryRequest. rustls also sends a plain X25519 share alongside it (the
/// hybrid's component share), so a classical X25519 server needs no extra round trip either.
#[cfg(all(feature = "non-fips", not(feature = "fips")))]
#[must_use]
pub(crate) fn provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        SECP384R1MLKEM1024,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
        SECP521R1,
    ];
    provider
}

/// The rustls provider: AWS-LC FIPS with approved suites and groups only (no ChaCha20, no plain
/// X25519), SecP256r1MLKEM768 first. Its first key share is approved through its ECDH P-256 element
/// (SP 800-56C rev2 section 2: the first element of a hybrid secret controls approval).
#[cfg(all(feature = "fips", not(feature = "non-fips")))]
#[must_use]
pub(crate) fn provider() -> CryptoProvider {
    let mut provider = rustls::crypto::default_fips_provider();
    provider.cipher_suites.retain(|suite| suite.fips());
    provider.kx_groups = vec![
        kx_group::SECP256R1MLKEM768,
        SECP384R1MLKEM1024,
        kx_group::X25519MLKEM768,
        kx_group::SECP384R1,
        kx_group::SECP256R1,
    ];
    provider
}

/// Makes [`provider`] the process's rustls provider, which reqwest builds every TLS config from.
/// Call it before building any HTTP client. A `fips` build refuses to go on unless the provider in
/// force is wholly FIPS (AWS-LC in FIPS mode, every suite and group approved).
pub(crate) fn install() -> anyhow::Result<()> {
    if CryptoProvider::get_default().is_none() {
        // Two threads may race here; the first install wins and both are this provider.
        let _ = provider().install_default();
    }
    #[cfg(feature = "fips")]
    anyhow::ensure!(
        CryptoProvider::get_default().is_some_and(|provider| provider.fips()),
        "the TLS provider is not in FIPS mode (AWS-LC FIPS with approved suites and groups only)"
    );
    Ok(())
}

/// SecP384r1MLKEM1024 (codepoint 0x11ED): ECDH P-384 and ML-KEM-1024, the classical element first
/// in both key shares and in the shared secret. rustls ships no such group, so it is composed from
/// rustls's own aws-lc-rs P-384 and ML-KEM-1024 groups, as Engine composes it.
static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &EcdhMlKem {
    classical: kx_group::SECP384R1,
    post_quantum: kx_group::MLKEM1024,
    name: NamedGroup::Unknown(0x11ed),
    classical_len: 97,
    post_quantum_client_len: 1568,
    post_quantum_server_len: 1568,
};

/// A hybrid group with the ECDH element first (the SecP*MLKEM* layout): the client share is the
/// ECDH point then the ML-KEM encapsulation key, the server share the ECDH point then the ML-KEM
/// ciphertext, and the shared secret the ECDH secret then the ML-KEM secret.
#[derive(Debug)]
struct EcdhMlKem {
    classical: &'static dyn SupportedKxGroup,
    post_quantum: &'static dyn SupportedKxGroup,
    name: NamedGroup,
    classical_len: usize,
    post_quantum_client_len: usize,
    post_quantum_server_len: usize,
}

/// `share` split into its ECDH and ML-KEM parts, when it is exactly `classical_len + pq_len` long.
fn split_share(
    share: &[u8],
    classical_len: usize,
    pq_len: usize,
) -> Result<(&[u8], &[u8]), rustls::Error> {
    if share.len() == classical_len + pq_len {
        Ok(share.split_at(classical_len))
    } else {
        Err(PeerMisbehaved::InvalidKeyShare.into())
    }
}

impl SupportedKxGroup for EcdhMlKem {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let classical = self.classical.start()?;
        let post_quantum = self.post_quantum.start()?;
        let pub_key = [classical.pub_key(), post_quantum.pub_key()].concat();
        Ok(Box::new(EcdhMlKemExchange {
            classical,
            post_quantum,
            name: self.name,
            classical_len: self.classical_len,
            post_quantum_server_len: self.post_quantum_server_len,
            pub_key,
        }))
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        let (classical_share, pq_share) = split_share(
            client_share,
            self.classical_len,
            self.post_quantum_client_len,
        )?;
        let classical = self.classical.start_and_complete(classical_share)?;
        let post_quantum = self.post_quantum.start_and_complete(pq_share)?;
        Ok(CompletedKeyExchange {
            group: self.name,
            pub_key: [
                classical.pub_key.as_slice(),
                post_quantum.pub_key.as_slice(),
            ]
            .concat(),
            secret: SharedSecret::from(
                [
                    classical.secret.secret_bytes(),
                    post_quantum.secret.secret_bytes(),
                ]
                .concat(),
            ),
        })
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    /// SP 800-56C rev2 section 2: in a hybrid secret Z' = Z || T the element that comes first (here
    /// the ECDH secret Z) controls approval.
    fn fips(&self) -> bool {
        self.classical.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct EcdhMlKemExchange {
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    name: NamedGroup,
    classical_len: usize,
    post_quantum_server_len: usize,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for EcdhMlKemExchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let (classical_share, pq_share) =
            split_share(peer, self.classical_len, self.post_quantum_server_len)?;
        let classical = self.classical.complete(classical_share)?;
        let post_quantum = self.post_quantum.complete(pq_share)?;
        Ok(SharedSecret::from(
            [classical.secret_bytes(), post_quantum.secret_bytes()].concat(),
        ))
    }

    /// The ECDH share alone may be offered and selected as its own group (one ClientHello carries
    /// both, as rustls does for its own hybrids).
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        self.classical.complete(peer)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

/// Ephemeral ECDH on secp521r1 over AWS-LC (rustls's aws-lc-rs provider has P-256 and P-384 only),
/// as Engine's software backend offers it. Not in the `fips` order (owner ruling, 4 Dec 2026).
#[cfg(all(feature = "non-fips", not(feature = "fips")))]
static SECP521R1: &dyn SupportedKxGroup = &P521;

#[cfg(all(feature = "non-fips", not(feature = "fips")))]
#[derive(Debug)]
struct P521;

#[cfg(all(feature = "non-fips", not(feature = "fips")))]
impl SupportedKxGroup for P521 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        use aws_lc_rs::agreement::{EphemeralPrivateKey, ECDH_P521};
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let priv_key = EphemeralPrivateKey::generate(&ECDH_P521, &rng)
            .map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| rustls::Error::FailedToGetRandomBytes)?
            .as_ref()
            .to_vec();
        Ok(Box::new(P521Exchange { priv_key, pub_key }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }

    fn fips(&self) -> bool {
        aws_lc_rs::try_fips_mode().is_ok()
    }
}

#[cfg(all(feature = "non-fips", not(feature = "fips")))]
struct P521Exchange {
    priv_key: aws_lc_rs::agreement::EphemeralPrivateKey,
    pub_key: Vec<u8>,
}

#[cfg(all(feature = "non-fips", not(feature = "fips")))]
impl ActiveKeyExchange for P521Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
        use aws_lc_rs::agreement::{agree_ephemeral, UnparsedPublicKey, ECDH_P521};
        // An uncompressed point only (RFC 8446 4.2.8.2), as rustls holds P-256 and P-384 to.
        if peer.first() != Some(&0x04) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let peer_key = UnparsedPublicKey::new(&ECDH_P521, peer);
        agree_ephemeral(self.priv_key, peer_key, (), |secret| {
            Ok(SharedSecret::from(secret))
        })
        .map_err(|()| PeerMisbehaved::InvalidKeyShare.into())
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group_codes(provider: &CryptoProvider) -> Vec<u16> {
        provider
            .kx_groups
            .iter()
            .map(|group| u16::from(group.name()))
            .collect()
    }

    #[cfg(all(feature = "non-fips", not(feature = "fips")))]
    #[test]
    fn the_default_order_is_engines_hybrids_first() {
        assert_eq!(
            group_codes(&provider()),
            [0x11ec, 0x11eb, 0x11ed, 0x001d, 0x0017, 0x0018, 0x0019]
        );
    }

    #[cfg(all(feature = "fips", not(feature = "non-fips")))]
    #[test]
    fn the_fips_order_is_engines_and_wholly_approved() {
        let provider = provider();
        assert_eq!(
            group_codes(&provider),
            [0x11eb, 0x11ed, 0x11ec, 0x0018, 0x0017]
        );
        assert!(
            provider.fips(),
            "every suite and group approved, AWS-LC in FIPS mode"
        );
        install().unwrap();
    }

    /// One exchange of `group` both ways: the server's secret is the client's.
    fn agree(group: &dyn SupportedKxGroup) -> (Vec<u8>, Vec<u8>) {
        let client = group.start().unwrap();
        let server = group.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.group, group.name());
        let client_secret = client.complete(&server.pub_key).unwrap();
        (
            client_secret.secret_bytes().to_vec(),
            server.secret.secret_bytes().to_vec(),
        )
    }

    #[test]
    fn secp384r1mlkem1024_agrees_and_lays_out_ecdh_first() {
        let client = SECP384R1MLKEM1024.start().unwrap();
        assert_eq!(client.pub_key().len(), 97 + 1568);
        assert_eq!(client.pub_key()[0], 0x04, "the P-384 point leads the share");
        let (hybrid_group, component) = client.hybrid_component().unwrap();
        assert_eq!(hybrid_group, NamedGroup::secp384r1);
        assert_eq!(component, &client.pub_key()[..97]);
        let (ecdh_share, mlkem_share) = client.pub_key().split_at(97);
        let ecdh_server = kx_group::SECP384R1.start_and_complete(ecdh_share).unwrap();
        let mlkem_server = kx_group::MLKEM1024.start_and_complete(mlkem_share).unwrap();
        let server_share = [
            ecdh_server.pub_key.as_slice(),
            mlkem_server.pub_key.as_slice(),
        ]
        .concat();
        let client_secret = client.complete(&server_share).unwrap();
        let secret = client_secret.secret_bytes();
        // 48 bytes of ECDH P-384 secret, then 32 of ML-KEM-1024.
        assert_eq!(secret.len(), 48 + 32);
        assert_eq!(&secret[..48], ecdh_server.secret.secret_bytes());
        assert_eq!(&secret[48..], mlkem_server.secret.secret_bytes());
        let (ours, theirs) = agree(SECP384R1MLKEM1024);
        assert_eq!(ours.len(), 48 + 32);
        assert_eq!(ours, theirs);
    }

    #[test]
    fn a_hybrid_share_of_the_wrong_length_is_refused() {
        let client = SECP384R1MLKEM1024.start().unwrap();
        let short = &client.pub_key()[..client.pub_key().len() - 1];
        assert!(SECP384R1MLKEM1024.start_and_complete(short).is_err());
        assert!(client.complete(&[0x04; 97]).is_err());
    }

    #[cfg(all(feature = "non-fips", not(feature = "fips")))]
    #[test]
    fn p521_agrees_and_refuses_a_compressed_point() {
        let (ours, theirs) = agree(SECP521R1);
        assert_eq!(ours.len(), 66);
        assert_eq!(ours, theirs);
        let client = SECP521R1.start().unwrap();
        let mut compressed = client.pub_key()[..67].to_vec();
        compressed[0] = 0x02;
        assert!(client.complete(&compressed).is_err());
    }
}
