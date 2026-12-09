// Licensed under the Apache-2.0 license

use crate::{ecdsa::EcdsaAlgorithm, CryptoError, Digest, SignatureAlgorithm};
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};

#[cfg(feature = "ml-dsa")]
use crate::ml_dsa::MldsaAlgorithm;

impl From<hkdf::InvalidLength> for CryptoError {
    fn from(_: hkdf::InvalidLength) -> Self {
        CryptoError::HashError(0)
    }
}

pub fn hkdf_derive_cdi(
    algs: SignatureAlgorithm,
    measurement: &Digest,
    info: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match algs {
        SignatureAlgorithm::Ecdsa(EcdsaAlgorithm::Bit256) => {
            let hk = Hkdf::<Sha256>::new(Some(info), measurement.as_slice());
            let mut cdi = [0u8; EcdsaAlgorithm::Bit256.curve_size()];
            hk.expand(measurement.as_slice(), &mut cdi)?;

            Ok(cdi.to_vec())
        }
        SignatureAlgorithm::Ecdsa(EcdsaAlgorithm::Bit384) => {
            let hk = Hkdf::<Sha384>::new(Some(info), measurement.as_slice());
            let mut cdi = [0u8; EcdsaAlgorithm::Bit384.curve_size()];
            hk.expand(measurement.as_slice(), &mut cdi)?;

            Ok(cdi.to_vec())
        }
        #[cfg(feature = "ml-dsa")]
        SignatureAlgorithm::Mldsa(MldsaAlgorithm::Mldsa87) => {
            // This block assumes that the size of `xi` is the same as `SHA256`.
            const _: () = assert!(MldsaAlgorithm::Mldsa87.seed_size() == 256 / 8);

            let hk = Hkdf::<Sha256>::new(Some(info), measurement.as_slice());
            let mut cdi = [0u8; MldsaAlgorithm::Mldsa87.seed_size()];
            hk.expand(measurement.as_slice(), &mut cdi)?;

            Ok(cdi.to_vec())
        }
    }
}

/// Derives the stable CDI by chaining HKDF over `node_infos`, root node first.
///
/// The software implementation has no hardware root secret, so `CDI_0` is all zeros.
pub fn hkdf_derive_stable_cdi(
    algs: SignatureAlgorithm,
    node_infos: &[&[u8]],
) -> Result<Vec<u8>, CryptoError> {
    macro_rules! chain {
        ($hash:ty, $size:expr) => {{
            let mut cdi = [0u8; $size];
            for info in node_infos {
                let mut next = [0u8; $size];
                Hkdf::<$hash>::new(None, &cdi).expand(info, &mut next)?;
                cdi = next;
            }
            cdi.to_vec()
        }};
    }

    Ok(match algs {
        SignatureAlgorithm::Ecdsa(EcdsaAlgorithm::Bit256) => {
            chain!(Sha256, EcdsaAlgorithm::Bit256.curve_size())
        }
        SignatureAlgorithm::Ecdsa(EcdsaAlgorithm::Bit384) => {
            chain!(Sha384, EcdsaAlgorithm::Bit384.curve_size())
        }
        #[cfg(feature = "ml-dsa")]
        SignatureAlgorithm::Mldsa(MldsaAlgorithm::Mldsa87) => {
            chain!(Sha256, MldsaAlgorithm::Mldsa87.seed_size())
        }
    })
}

pub fn hkdf_get_priv_key(
    algs: SignatureAlgorithm,
    cdi: &[u8],
    label: &[u8],
    info: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match algs {
        SignatureAlgorithm::Ecdsa(EcdsaAlgorithm::Bit256) => {
            let hk = Hkdf::<Sha256>::new(Some(info), cdi);
            let mut priv_key = [0u8; EcdsaAlgorithm::Bit256.curve_size()];
            hk.expand(label, &mut priv_key)?;

            Ok(priv_key.into())
        }
        SignatureAlgorithm::Ecdsa(EcdsaAlgorithm::Bit384) => {
            let hk = Hkdf::<Sha384>::new(Some(info), cdi);
            let mut priv_key = [0u8; EcdsaAlgorithm::Bit384.curve_size()];
            hk.expand(label, &mut priv_key)?;

            Ok(priv_key.into())
        }
        #[cfg(feature = "ml-dsa")]
        SignatureAlgorithm::Mldsa(MldsaAlgorithm::Mldsa87) => {
            let hk = Hkdf::<Sha256>::new(Some(info), cdi);
            let mut priv_key = [0u8; MldsaAlgorithm::Mldsa87.seed_size()];
            hk.expand(label, &mut priv_key)?;

            Ok(priv_key.into())
        }
    }
}
