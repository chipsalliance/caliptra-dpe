// Licensed under the Apache-2.0 license.
use super::CommandExecution;
use crate::{
    context::{ContextHandle, ContextType},
    dpe_instance::{DpeEnv, DpeInstance, StableCdiInfos},
    error::{DpeErrorCode, InternalErrorCode},
    okref, DpeProfile,
};
use bitflags::bitflags;
#[cfg(feature = "cfi")]
use caliptra_cfi_derive::cfi_impl_fn;
#[cfg(feature = "cfi")]
use caliptra_cfi_lib::{cfi_assert, cfi_assert_bool, cfi_assert_ne, cfi_launder};
#[cfg(any(feature = "p256", feature = "p384"))]
use caliptra_dpe_crypto::ecdsa::EcdsaSignature;
use caliptra_dpe_crypto::{SignData, Signature};
use caliptra_dpe_response_buffer::ResponseBuffer;
use cfg_if::cfg_if;
#[cfg(feature = "ml-dsa")]
use core::mem::size_of;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

#[cfg(feature = "ml-dsa")]
use crate::response::SignMlDsaResp;
#[cfg(feature = "p256")]
use crate::response::SignP256Resp;
#[cfg(feature = "p384")]
use crate::response::SignP384Resp;

#[repr(C, align(4))]
#[derive(Debug, PartialEq, Eq, IntoBytes, FromBytes, Immutable, KnownLayout)]
pub struct SignFlags(pub u32);

bitflags! {
    impl SignFlags: u32 {
        /// Selects `SignMldsa87RawCmd`, where `raw_data[..size]` supplies the
        /// ML-DSA message.
        const IS_RAW = 1 << 0;
        /// Supplies a FIPS 204 context with a raw ML-DSA message.
        ///
        /// FIPS 204, Algorithm 2, requires `|ctx| <= 255` and encodes the
        /// context length as `IntegerToBytes(|ctx|, 1)` when constructing `M'`.
        ///
        /// This flag is interpreted only when `IS_RAW` is set. The first `size`
        /// bytes of `raw_data` are encoded as
        /// `context_len: u8 || context[context_len] ||
        /// message[size - 1 - context_len]`.
        ///
        /// The context is `raw_data[1..1 + context_len]`, and the message is
        /// `raw_data[1 + context_len..size]`. The encoding is invalid when
        /// `1 + context_len > size`. Without this flag, `raw_data[..size]` is
        /// the message and the ML-DSA context is empty.
        const HAS_CONTEXT = 1 << 1;
    }
}

#[cfg(feature = "ml-dsa")]
pub(super) const MLDSA87_RAW_MAX_SIZE: usize = 1024;

#[cfg(feature = "ml-dsa")]
#[repr(C, align(4))]
#[derive(Debug, PartialEq, Eq, IntoBytes, FromBytes, Immutable, KnownLayout)]
pub(super) struct SignMldsa87Header {
    pub handle: ContextHandle,
    pub label: [u8; 48],
    pub flags: SignFlags,
}

#[cfg(feature = "ml-dsa")]
#[repr(C, align(4))]
#[derive(Debug, PartialEq, Eq, IntoBytes, FromBytes, Immutable, KnownLayout)]
pub struct SignMldsa87RawCmd {
    pub handle: ContextHandle,
    pub label: [u8; 48],
    pub flags: SignFlags,
    pub size: u32,
    pub raw_data: [u8; MLDSA87_RAW_MAX_SIZE],
}

#[derive(Debug, PartialEq, Eq)]
pub enum SignCommand<'a> {
    #[cfg(feature = "p256")]
    P256(&'a SignP256Cmd),
    #[cfg(feature = "p384")]
    P384(&'a SignP384Cmd),
    #[cfg(feature = "ml-dsa")]
    Mldsa87(&'a SignMldsa87Cmd),
    #[cfg(feature = "ml-dsa")]
    Mldsa87Raw(&'a SignMldsa87RawCmd),
}

impl SignCommand<'_> {
    pub fn deserialize(
        profile: DpeProfile,
        bytes: &'_ [u8],
    ) -> Result<SignCommand<'_>, DpeErrorCode> {
        match profile {
            #[cfg(feature = "p256")]
            DpeProfile::P256Sha256 => SignCommand::parse_command(SignCommand::P256, bytes),
            #[cfg(feature = "p384")]
            DpeProfile::P384Sha384 => SignCommand::parse_command(SignCommand::P384, bytes),
            #[cfg(feature = "ml-dsa")]
            DpeProfile::Mldsa87 => SignCommand::deserialize_mldsa87(bytes),
        }
    }

    #[cfg(feature = "ml-dsa")]
    fn deserialize_mldsa87(bytes: &'_ [u8]) -> Result<SignCommand<'_>, DpeErrorCode> {
        // Only need the prefix to inspect the flags.
        let header = SignMldsa87Header::ref_from_prefix(bytes)
            .map_err(|_| DpeErrorCode::InvalidArgument)?
            .0;

        if header.flags.contains(SignFlags::IS_RAW) {
            // Raw mode uses a fixed-size command struct.
            if bytes.len() < size_of::<SignMldsa87RawCmd>() {
                return Err(DpeErrorCode::InvalidArgument);
            }

            let cmd = SignMldsa87RawCmd::ref_from_prefix(bytes)
                .map_err(|_| DpeErrorCode::InvalidArgument)?
                .0;

            let size = cmd.size as usize;
            if size > MLDSA87_RAW_MAX_SIZE {
                return Err(DpeErrorCode::InvalidArgument);
            }

            Ok(SignCommand::Mldsa87Raw(cmd))
        } else {
            // Legacy fixed-size command, safe to parse normally.
            SignCommand::parse_command(SignCommand::Mldsa87, bytes)
        }
    }

    pub fn parse_command<'a, T: FromBytes + KnownLayout + Immutable + 'a>(
        build: impl FnOnce(&'a T) -> SignCommand<'a>,
        bytes: &'a [u8],
    ) -> Result<SignCommand<'a>, DpeErrorCode> {
        let (prefix, _remaining_bytes) =
            T::ref_from_prefix(bytes).map_err(|_| DpeErrorCode::InvalidArgument)?;
        Ok(build(prefix))
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            #[cfg(feature = "p256")]
            SignCommand::P256(cmd) => cmd.as_bytes(),
            #[cfg(feature = "p384")]
            SignCommand::P384(cmd) => cmd.as_bytes(),
            #[cfg(feature = "ml-dsa")]
            SignCommand::Mldsa87(cmd) => cmd.as_bytes(),
            #[cfg(feature = "ml-dsa")]
            SignCommand::Mldsa87Raw(cmd) => cmd.as_bytes(),
        }
    }
}

impl CommandExecution for SignCommand<'_> {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        self.sign_with(dpe, env, locality, out, false)
    }
}

impl SignCommand<'_> {
    /// Signs with a key derived from the CDI of `dice-derivation`, or from `stable-cdi-derivation`
    /// when `stable` is set.
    #[inline(never)]
    pub(super) fn sign_with(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
        stable: bool,
    ) -> Result<usize, DpeErrorCode> {
        let (handle, label, data) = match *self {
            #[cfg(feature = "p256")]
            SignCommand::P256(cmd) => (
                &cmd.handle,
                cmd.label.as_slice(),
                SignData::Digest(cmd.digest.into()),
            ),
            #[cfg(feature = "p384")]
            SignCommand::P384(cmd) => (
                &cmd.handle,
                cmd.label.as_slice(),
                SignData::Digest(cmd.digest.into()),
            ),
            #[cfg(feature = "ml-dsa")]
            SignCommand::Mldsa87(cmd) => (
                &cmd.handle,
                cmd.label.as_slice(),
                SignData::Mu(cmd.digest.into()),
            ),
            #[cfg(feature = "ml-dsa")]
            SignCommand::Mldsa87Raw(cmd) => {
                let raw_data = cmd
                    .raw_data
                    .get(..cmd.size as usize)
                    .ok_or(DpeErrorCode::InvalidArgument)?;
                let data = if cmd.flags.contains(SignFlags::HAS_CONTEXT) {
                    let (&context_len, payload) = raw_data
                        .split_first()
                        .ok_or(DpeErrorCode::InvalidArgument)?;
                    let context_len = context_len as usize;
                    let context = payload
                        .get(..context_len)
                        .ok_or(DpeErrorCode::InvalidArgument)?;
                    let message = payload
                        .get(context_len..)
                        .ok_or(DpeErrorCode::InvalidArgument)?;
                    SignData::RawWithContext { context, message }
                } else {
                    SignData::Raw(raw_data)
                };
                (&cmd.handle, cmd.label.as_slice(), data)
            }
        };
        let idx = env.state().get_active_context_pos(handle, locality)?;
        let context = env
            .state()
            .contexts
            .get(idx)
            .ok_or(DpeErrorCode::from(InternalErrorCode::ContextIndexOob))?;

        if context.context_type == ContextType::Simulation {
            return Err(DpeErrorCode::InvalidArgument);
        }

        cfg_if! {
            if #[cfg(feature = "cfi")] {
                cfi_assert_ne(context.context_type, ContextType::Simulation);
            }
        }

        let sig = sign(dpe, env, idx, label, &data, stable);
        let sig_ref = okref(&sig)?;

        // Rotate the handle if it isn't the default context.
        let mut ctx = env.state().contexts[idx];
        dpe.roll_onetime_use_handle(env, &mut ctx)?;

        #[allow(unreachable_patterns)]
        let result = match sig_ref {
            #[cfg(feature = "p256")]
            Signature::Ecdsa(EcdsaSignature::Ecdsa256(sig)) => {
                let (&sig_r, &sig_s) = sig.as_slice();
                write_response(
                    SignP256Resp {
                        new_context_handle: ctx.handle,
                        sig_r,
                        sig_s,
                        resp_hdr: dpe.response_hdr(DpeErrorCode::NoError),
                    }
                    .as_bytes(),
                    out,
                )
            }
            #[cfg(feature = "p384")]
            Signature::Ecdsa(EcdsaSignature::Ecdsa384(sig)) => {
                let (&sig_r, &sig_s) = sig.as_slice();
                write_response(
                    SignP384Resp {
                        new_context_handle: ctx.handle,
                        sig_r,
                        sig_s,
                        resp_hdr: dpe.response_hdr(DpeErrorCode::NoError),
                    }
                    .as_bytes(),
                    out,
                )
            }
            #[cfg(feature = "ml-dsa")]
            Signature::Mldsa(caliptra_dpe_crypto::ml_dsa::MldsaSignature(sig)) => write_response(
                SignMlDsaResp {
                    new_context_handle: ctx.handle,
                    sig: *sig,
                    _padding: [0; 1],
                    resp_hdr: dpe.response_hdr(DpeErrorCode::NoError),
                }
                .as_bytes(),
                out,
            ),
            _ => Err(DpeErrorCode::InvalidArgument),
        };

        if result.is_ok() {
            env.state().contexts[idx] = ctx;
        }
        result
    }
}

fn write_response(bytes: &[u8], out: &mut dyn ResponseBuffer) -> Result<usize, DpeErrorCode> {
    out.write_at(0, bytes)
        .map_err(|_| DpeErrorCode::InvalidResponseBuf)?;
    Ok(bytes.len())
}

/// Signs `digest` using ECDSA
///
/// # Arguments
///
/// * `dpe` - DPE instance
/// * `env` - DPE environment containing Crypto and Platform implementations
/// * `idx` - The index of the context where the measurement hash is computed from
/// * `digest` - The data to be signed
/// * `stable` - Derive the CDI with `stable-cdi-derivation` instead of `dice-derivation`
fn sign(
    dpe: &mut DpeInstance,
    env: &mut dyn DpeEnv,
    idx: usize,
    label: &[u8],
    data: &SignData,
    stable: bool,
) -> Result<Signature, DpeErrorCode> {
    let mut sig = Signature::zeroed(env.crypto().signature_algorithm());
    let cdi = if stable {
        let infos = StableCdiInfos::new(&env.state().contexts, idx)?;
        infos.derive(env.crypto())?
    } else {
        let cdi_digest = dpe.compute_measurement_hash(env, idx)?;
        env.crypto().derive_cdi(&cdi_digest, b"DPE")?
    };
    let profile = dpe.profile;
    let context = profile.key_context();
    let key_pair = cdi.derive_key_pair(label, context);
    let key_pair_ok = key_pair.is_ok();
    #[cfg(feature = "cfi")]
    let key_pair_ok = cfi_launder(key_pair_ok);
    if key_pair_ok {
        #[cfg(feature = "cfi")]
        cfi_assert!(key_pair.is_ok());
    } else {
        #[cfg(feature = "cfi")]
        cfi_assert!(key_pair.is_err());
    }
    let signer = key_pair?;
    signer.sign(data, &mut sig)?;
    Ok(sig)
}

#[repr(C, align(4))]
#[derive(Debug, PartialEq, Eq, IntoBytes, FromBytes, Immutable, KnownLayout)]
pub struct SignP256Cmd {
    pub handle: ContextHandle,
    pub label: [u8; 32],
    pub flags: SignFlags,
    pub digest: [u8; 32],
}

#[cfg(feature = "p256")]
impl CommandExecution for SignP256Cmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        SignCommand::P256(self).execute_serialized(dpe, env, locality, out)
    }
}

#[repr(C, align(4))]
#[derive(Debug, PartialEq, Eq, IntoBytes, FromBytes, Immutable, KnownLayout)]
pub struct SignP384Cmd {
    pub handle: ContextHandle,
    pub label: [u8; 48],
    pub flags: SignFlags,
    pub digest: [u8; 48],
}

#[cfg(feature = "p384")]
impl CommandExecution for SignP384Cmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        SignCommand::P384(self).execute_serialized(dpe, env, locality, out)
    }
}

#[cfg(feature = "ml-dsa")]
#[repr(C, align(4))]
#[derive(Debug, PartialEq, Eq, IntoBytes, FromBytes, Immutable, KnownLayout)]
#[allow(dead_code)]
pub struct SignMldsa87Cmd {
    pub handle: ContextHandle,
    pub label: [u8; 48],
    pub flags: SignFlags,
    pub digest: [u8; 64],
}

#[cfg(feature = "ml-dsa")]
impl CommandExecution for SignMldsa87Cmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        SignCommand::Mldsa87(self).execute_serialized(dpe, env, locality, out)
    }
}

#[cfg(feature = "ml-dsa")]
impl CommandExecution for SignMldsa87RawCmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        SignCommand::Mldsa87Raw(self).execute_serialized(dpe, env, locality, out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    #[cfg(any(feature = "p256", feature = "p384"))]
    use crate::commands::tests::TEST_DIGEST;
    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    use crate::commands::{sign::SignMldsa87Cmd as SignCmd, CertifyKeyMldsa87Cmd as CertifyKeyCmd};
    #[cfg(all(feature = "p256", not(feature = "p384")))]
    use crate::commands::{sign::SignP256Cmd as SignCmd, CertifyKeyP256Cmd as CertifyKeyCmd};
    #[cfg(feature = "p384")]
    use crate::commands::{sign::SignP384Cmd as SignCmd, CertifyKeyP384Cmd as CertifyKeyCmd};
    use crate::{
        commands::{
            certify_key::{CertifyKeyCommand, CertifyKeyFlags},
            derive_context::DeriveContextFlags,
            tests::TEST_LABEL,
            Command, CommandHdr, DeriveContextCmd, InitCtxCmd,
        },
        dpe_instance::tests::{
            test_state, DPE_PROFILE, RANDOM_HANDLE, SIMULATION_HANDLE, TEST_LOCALITIES,
        },
        response::{Response, SignResp},
        tci::TciMeasurement,
        test_env, AlignedBuf,
    };
    use caliptra_cfi_lib::CfiCounter;
    use core::mem::size_of;
    #[cfg(any(feature = "p256", feature = "p384"))]
    use openssl::{
        x509::X509,
        {bn::BigNum, ecdsa::EcdsaSig},
    };
    use zerocopy::IntoBytes;

    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    const TEST_SIGN_DIGEST: [u8; 64] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
        49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64,
    ];
    #[cfg(any(feature = "p256", feature = "p384"))]
    const TEST_SIGN_DIGEST: [u8; DPE_PROFILE.hash_size()] = TEST_DIGEST;

    const TEST_SIGN_CMD: SignCmd = SignCmd {
        handle: SIMULATION_HANDLE,
        label: TEST_LABEL,
        flags: SignFlags(0x1234_5678),
        digest: TEST_SIGN_DIGEST,
    };

    #[test]
    fn test_deserialize_sign() {
        CfiCounter::reset_for_test();
        let hdr = CommandHdr::new(DPE_PROFILE, Command::SIGN);
        let mut buf = AlignedBuf::<{ size_of::<CommandHdr>() + size_of::<SignCmd>() }>::new();
        let command = buf.as_mut_bytes();
        command[..size_of::<CommandHdr>()].copy_from_slice(hdr.as_bytes());
        command[size_of::<CommandHdr>()..].copy_from_slice(TEST_SIGN_CMD.as_bytes());

        #[cfg(feature = "p384")]
        let expected = Command::Sign(SignCommand::P384(&TEST_SIGN_CMD));
        #[cfg(all(feature = "p256", not(feature = "p384")))]
        let expected = Command::Sign(SignCommand::P256(&TEST_SIGN_CMD));
        #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
        let expected = Command::Sign(SignCommand::Mldsa87(&TEST_SIGN_CMD));
        assert_eq!(Ok(expected), Command::deserialize(DPE_PROFILE, command));
    }

    #[test]
    fn test_bad_command_inputs() {
        CfiCounter::reset_for_test();
        let mut state = test_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        // Bad handle.
        assert_eq!(
            Err(DpeErrorCode::InvalidHandle),
            SignCmd {
                handle: ContextHandle([0xff; ContextHandle::SIZE]),
                label: TEST_LABEL,
                flags: SignFlags::empty(),
                digest: TEST_SIGN_DIGEST
            }
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        );

        // Wrong locality.
        assert!(env
            .state
            .get_active_context_pos(&ContextHandle::default(), TEST_LOCALITIES[0])
            .is_ok());
        assert_eq!(
            Err(DpeErrorCode::InvalidLocality),
            SignCmd {
                handle: ContextHandle::default(),
                label: TEST_LABEL,
                flags: SignFlags::empty(),
                digest: TEST_SIGN_DIGEST
            }
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[1])
        );

        // Simulation contexts should not support the Sign command.
        InitCtxCmd::new_simulation()
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap();
        assert!(env
            .state
            .get_active_context_pos(&RANDOM_HANDLE, TEST_LOCALITIES[0])
            .is_ok());
        assert_eq!(
            Err(DpeErrorCode::InvalidArgument),
            SignCmd {
                handle: RANDOM_HANDLE,
                label: TEST_LABEL,
                flags: SignFlags::empty(),
                digest: TEST_SIGN_DIGEST
            }
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    #[allow(unreachable_patterns)]
    fn test_asymmetric() {
        CfiCounter::reset_for_test();
        let mut state = test_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        for i in 0..3 {
            DeriveContextCmd {
                handle: ContextHandle::default(),
                data: TciMeasurement([i; DPE_PROFILE.hash_size()]),
                flags: DeriveContextFlags::MAKE_DEFAULT | DeriveContextFlags::INPUT_ALLOW_X509,
                tci_type: i as u32,
                target_locality: 0,
                svn: 0,
            }
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap();
        }

        let sign_resp = {
            let cmd = SignCmd {
                handle: ContextHandle::default(),
                label: TEST_LABEL,
                flags: SignFlags::empty(),
                digest: TEST_SIGN_DIGEST,
            };
            match cmd.execute(&mut dpe, &mut env, TEST_LOCALITIES[0]).unwrap() {
                Response::Sign(resp) => resp,
                _ => panic!("Incorrect response type"),
            }
        };

        let certify_resp = {
            let cmd = CertifyKeyCmd {
                handle: ContextHandle::default(),
                flags: CertifyKeyFlags::empty(),
                label: TEST_LABEL,
                format: CertifyKeyCommand::FORMAT_X509,
            };
            match CertifyKeyCommand::from(&cmd)
                .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
                .unwrap()
            {
                Response::CertifyKey(resp) => resp,
                _ => panic!("Incorrect response type"),
            }
        };
        match DPE_PROFILE {
            #[cfg(feature = "p256")]
            DpeProfile::P256Sha256 => {
                let cert_bytes = certify_resp.cert().unwrap();
                let (r, s) = match sign_resp {
                    SignResp::P256(resp) => (resp.sig_r.to_vec(), resp.sig_s.to_vec()),
                    _ => panic!("Incorrect response type"),
                };
                let sig = EcdsaSig::from_private_components(
                    BigNum::from_slice(&r).unwrap(),
                    BigNum::from_slice(&s).unwrap(),
                )
                .unwrap();
                let x509 = X509::from_der(cert_bytes).unwrap();
                let pub_key = x509.public_key().unwrap().ec_key().unwrap();
                assert!(sig.verify(&TEST_SIGN_DIGEST, &pub_key).unwrap());
            }
            #[cfg(feature = "p384")]
            DpeProfile::P384Sha384 => {
                let cert_bytes = certify_resp.cert().unwrap();
                let (r, s) = match sign_resp {
                    SignResp::P384(resp) => (resp.sig_r.to_vec(), resp.sig_s.to_vec()),
                    _ => panic!("Incorrect response type"),
                };
                let sig = EcdsaSig::from_private_components(
                    BigNum::from_slice(&r).unwrap(),
                    BigNum::from_slice(&s).unwrap(),
                )
                .unwrap();
                let x509 = X509::from_der(cert_bytes).unwrap();
                let pub_key = x509.public_key().unwrap().ec_key().unwrap();
                assert!(sig.verify(&TEST_SIGN_DIGEST, &pub_key).unwrap());
            }
            #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
            DpeProfile::Mldsa87 => {
                use crate::response::CertifyKeyResp;
                use ml_dsa::{EncodedSignature, EncodedVerifyingKey, VerifyingKey};

                let sig_bytes = match sign_resp {
                    SignResp::Mldsa87(resp) => resp.sig,
                    _ => panic!("Incorrect response type"),
                };
                let encoded_sig =
                    EncodedSignature::<ml_dsa::MlDsa87>::try_from(sig_bytes.as_slice())
                        .expect("Invalid signature length");
                let sig =
                    ml_dsa::Signature::decode(&encoded_sig).expect("Error decoding signature");

                let key_bytes = match certify_resp {
                    CertifyKeyResp::Mldsa87(resp) => resp.header.pubkey,
                    _ => panic!("Expected Mldsa87 CertifyKeyResp"),
                };

                let encoded_vk =
                    EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(key_bytes.as_slice()).unwrap();
                let vk = VerifyingKey::<ml_dsa::MlDsa87>::decode(&encoded_vk);

                assert!(vk.verify_mu((&TEST_SIGN_DIGEST).into(), &sig));
            }
            _ => panic!("Unsupported profile"),
        }
    }

    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    #[test]
    fn test_deserialize_sign_raw_mode() {
        CfiCounter::reset_for_test();
        // Test raw mode deserialization (fixed-size command with max payload)
        let raw_data = b"test_raw_data_to_sign";
        let mut raw_buf = [0u8; MLDSA87_RAW_MAX_SIZE];
        raw_buf[..raw_data.len()].copy_from_slice(raw_data);

        let binding = SignMldsa87RawCmd {
            handle: SIMULATION_HANDLE,
            label: TEST_LABEL,
            flags: SignFlags::IS_RAW,
            size: raw_data.len() as u32,
            raw_data: raw_buf,
        };
        let cmd_bytes = binding.as_bytes();

        // Test deserialization
        let cmd = SignCommand::deserialize(DPE_PROFILE, cmd_bytes).unwrap();
        match cmd {
            #[cfg(feature = "ml-dsa")]
            SignCommand::Mldsa87Raw(cmd) => {
                assert_eq!(cmd.handle.0, SIMULATION_HANDLE.0);
                assert_eq!(cmd.label, TEST_LABEL);
                assert_eq!(&cmd.raw_data[..(cmd.size as usize)], raw_data);
            }
            _ => panic!("Expected Mldsa87Raw variant"),
        }
    }

    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    #[test]
    fn test_deserialize_sign_raw_mode_invalid_buffer() {
        CfiCounter::reset_for_test();
        // Test that invalid buffer size (exceeds the max allowed) is rejected.
        let cmd = SignMldsa87RawCmd {
            handle: SIMULATION_HANDLE,
            label: TEST_LABEL,
            flags: SignFlags::IS_RAW,
            size: (MLDSA87_RAW_MAX_SIZE as u32 + 1),
            raw_data: [0u8; MLDSA87_RAW_MAX_SIZE],
        };

        // Test deserialization should fail
        let cmd = SignCommand::deserialize(DPE_PROFILE, cmd.as_bytes());
        assert!(cmd.is_err());
        assert_eq!(cmd.unwrap_err(), DpeErrorCode::InvalidArgument);
    }

    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    #[test]
    fn test_sign_raw_mode_rejects_invalid_context_encoding() {
        CfiCounter::reset_for_test();
        let mut state = test_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let response = SignMldsa87RawCmd {
            handle: ContextHandle::default(),
            label: TEST_LABEL,
            flags: SignFlags::IS_RAW | SignFlags::HAS_CONTEXT,
            size: 1,
            raw_data: {
                let mut raw_data = [0u8; MLDSA87_RAW_MAX_SIZE];
                raw_data[0] = 1;
                raw_data
            },
        }
        .execute(&mut dpe, &mut env, TEST_LOCALITIES[0]);

        assert_eq!(response, Err(DpeErrorCode::InvalidArgument));
    }

    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    #[test]
    fn test_deserialize_sign_non_raw_mode() {
        CfiCounter::reset_for_test();
        // Test that non-raw mode still works (backward compatibility)
        let hdr = CommandHdr::new(DPE_PROFILE, Command::SIGN);
        let mut buf = AlignedBuf::<{ size_of::<CommandHdr>() + size_of::<SignCmd>() }>::new();
        let command = buf.as_mut_bytes();
        command[..size_of::<CommandHdr>()].copy_from_slice(hdr.as_bytes());
        command[size_of::<CommandHdr>()..].copy_from_slice(TEST_SIGN_CMD.as_bytes());

        let cmd = Command::deserialize(DPE_PROFILE, command);
        assert!(cmd.is_ok());

        match cmd.unwrap() {
            Command::Sign(SignCommand::Mldsa87(_)) => {
                // Expected
            }
            _ => panic!("Expected Mldsa87 variant for non-raw mode"),
        }
    }

    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    #[test]
    #[allow(unreachable_patterns)]
    fn test_sign_raw_mode_signature_is_valid() {
        CfiCounter::reset_for_test();
        let mut state = test_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let raw_data = b"test raw signing message";
        let mut raw_buf = [0u8; MLDSA87_RAW_MAX_SIZE];
        raw_buf[..raw_data.len()].copy_from_slice(raw_data);

        let response = SignMldsa87RawCmd {
            handle: ContextHandle::default(),
            label: TEST_LABEL,
            flags: SignFlags::IS_RAW,
            size: raw_data.len() as u32,
            raw_data: raw_buf,
        }
        .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        .unwrap();

        let sign_resp = match response {
            Response::Sign(SignResp::Mldsa87(resp)) => resp,
            _ => panic!("Incorrect response type"),
        };

        let certify_resp = {
            let cmd = CertifyKeyCmd {
                handle: ContextHandle::default(),
                flags: CertifyKeyFlags::empty(),
                label: TEST_LABEL,
                format: CertifyKeyCommand::FORMAT_X509,
            };
            match CertifyKeyCommand::from(&cmd)
                .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
                .unwrap()
            {
                Response::CertifyKey(resp) => resp,
                _ => panic!("Incorrect response type"),
            }
        };

        use crate::response::CertifyKeyResp;
        use ml_dsa::signature::Verifier;
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, VerifyingKey};

        let sig_bytes = sign_resp.sig;
        let encoded_sig = EncodedSignature::<ml_dsa::MlDsa87>::try_from(sig_bytes.as_slice())
            .expect("Invalid signature length");
        let sig = ml_dsa::Signature::decode(&encoded_sig).expect("Error decoding signature");

        let key_bytes = match certify_resp {
            CertifyKeyResp::Mldsa87(resp) => resp.header.pubkey,
            _ => panic!("Expected Mldsa87 CertifyKeyResp"),
        };

        let encoded_vk =
            EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(key_bytes.as_slice()).unwrap();
        let vk = VerifyingKey::<ml_dsa::MlDsa87>::decode(&encoded_vk);

        assert!(vk.verify(raw_data, &sig).is_ok());
    }

    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    #[test]
    #[allow(unreachable_patterns)]
    fn test_sign_raw_mode_with_context_signature_is_valid() {
        CfiCounter::reset_for_test();
        let mut state = test_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let context = b"responder-challenge_auth signing";
        let message = b"test raw signing message";
        let mut raw_data = [0u8; MLDSA87_RAW_MAX_SIZE];
        raw_data[0] = context.len() as u8;
        raw_data[1..1 + context.len()].copy_from_slice(context);
        raw_data[1 + context.len()..1 + context.len() + message.len()].copy_from_slice(message);

        let response = SignMldsa87RawCmd {
            handle: ContextHandle::default(),
            label: TEST_LABEL,
            flags: SignFlags::IS_RAW | SignFlags::HAS_CONTEXT,
            size: (1 + context.len() + message.len()) as u32,
            raw_data,
        }
        .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        .unwrap();

        let sign_resp = match response {
            Response::Sign(SignResp::Mldsa87(resp)) => resp,
            _ => panic!("Incorrect response type"),
        };

        let certify_resp = {
            let cmd = CertifyKeyCmd {
                handle: ContextHandle::default(),
                flags: CertifyKeyFlags::empty(),
                label: TEST_LABEL,
                format: CertifyKeyCommand::FORMAT_X509,
            };
            match CertifyKeyCommand::from(&cmd)
                .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
                .unwrap()
            {
                Response::CertifyKey(resp) => resp,
                _ => panic!("Incorrect response type"),
            }
        };

        use crate::response::CertifyKeyResp;
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, VerifyingKey};

        let encoded_sig = EncodedSignature::<ml_dsa::MlDsa87>::try_from(sign_resp.sig.as_slice())
            .expect("Invalid signature length");
        let sig = ml_dsa::Signature::decode(&encoded_sig).expect("Error decoding signature");
        let key_bytes = match certify_resp {
            CertifyKeyResp::Mldsa87(resp) => resp.header.pubkey,
            _ => panic!("Expected Mldsa87 CertifyKeyResp"),
        };
        let encoded_vk =
            EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(key_bytes.as_slice()).unwrap();
        let vk = VerifyingKey::<ml_dsa::MlDsa87>::decode(&encoded_vk);

        assert!(vk.verify_with_context(message, context, &sig));
        assert!(!vk.verify_with_context(message, b"wrong context", &sig));
    }
}
