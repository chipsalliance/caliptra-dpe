// Licensed under the Apache-2.0 license.
use super::CommandExecution;
use crate::{
    context::ContextHandle,
    dpe_instance::{DpeEnv, DpeInstance},
    error::{DpeErrorCode, InternalErrorCode},
    x509::{create_dpe_cert, CreateDpeCertArgs, CreateDpeCertResult},
    DpeFlags, DpeProfile,
};
use bitflags::bitflags;
#[cfg(feature = "cfi")]
use caliptra_cfi_derive::cfi_impl_fn;
#[cfg(feature = "cfi")]
use caliptra_cfi_lib::{cfi_assert, cfi_assert_bool, cfi_assert_eq};
#[cfg(any(feature = "p256", feature = "p384"))]
use caliptra_dpe_crypto::ecdsa::EcdsaPubKey;
use caliptra_dpe_crypto::PubKey;
use caliptra_dpe_response_buffer::{OffsetResponseBuffer, ResponseBuffer};
use cfg_if::cfg_if;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

#[cfg(not(feature = "disable_x509"))]
#[repr(C, align(4))]
#[derive(Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct CertifyKeyFlags(pub u32);

bitflags! {
    impl CertifyKeyFlags: u32 {}
}

#[derive(Debug, PartialEq, Eq)]
pub enum CertifyKeyCommand<'a> {
    #[cfg(feature = "p256")]
    P256(&'a CertifyKeyP256Cmd),
    #[cfg(feature = "p384")]
    P384(&'a CertifyKeyP384Cmd),
    #[cfg(feature = "ml-dsa")]
    Mldsa87(&'a CertifyKeyMldsa87Cmd),
}

impl CertifyKeyCommand<'_> {
    pub const FORMAT_X509: u32 = 0;
    pub const FORMAT_CSR: u32 = 1;

    pub fn deserialize(
        profile: DpeProfile,
        bytes: &'_ [u8],
    ) -> Result<CertifyKeyCommand<'_>, DpeErrorCode> {
        match profile {
            #[cfg(feature = "p256")]
            DpeProfile::P256Sha256 => {
                CertifyKeyCommand::parse_command(CertifyKeyCommand::P256, bytes)
            }
            #[cfg(feature = "p384")]
            DpeProfile::P384Sha384 => {
                CertifyKeyCommand::parse_command(CertifyKeyCommand::P384, bytes)
            }
            #[cfg(feature = "ml-dsa")]
            DpeProfile::Mldsa87 => {
                CertifyKeyCommand::parse_command(CertifyKeyCommand::Mldsa87, bytes)
            }
        }
    }

    pub fn parse_command<'a, T: FromBytes + KnownLayout + Immutable + 'a>(
        build: impl FnOnce(&'a T) -> CertifyKeyCommand<'a>,
        bytes: &'a [u8],
    ) -> Result<CertifyKeyCommand<'a>, DpeErrorCode> {
        let (prefix, _remaining_bytes) =
            T::ref_from_prefix(bytes).map_err(|_| DpeErrorCode::InvalidArgument)?;
        Ok(build(prefix))
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            #[cfg(feature = "p256")]
            CertifyKeyCommand::P256(cmd) => cmd.as_bytes(),
            #[cfg(feature = "p384")]
            CertifyKeyCommand::P384(cmd) => cmd.as_bytes(),
            #[cfg(feature = "ml-dsa")]
            CertifyKeyCommand::Mldsa87(cmd) => cmd.as_bytes(),
        }
    }

    pub fn format(&self) -> u32 {
        match self {
            #[cfg(feature = "p256")]
            CertifyKeyCommand::P256(cmd) => cmd.format,
            #[cfg(feature = "p384")]
            CertifyKeyCommand::P384(cmd) => cmd.format,
            #[cfg(feature = "ml-dsa")]
            CertifyKeyCommand::Mldsa87(cmd) => cmd.format,
        }
    }

    fn response_header(&self) -> CertifyKeyResponseHeader {
        match self {
            #[cfg(feature = "p256")]
            CertifyKeyCommand::P256(_) => CertifyKeyResponseHeader::P256,
            #[cfg(feature = "p384")]
            CertifyKeyCommand::P384(_) => CertifyKeyResponseHeader::P384,
            #[cfg(feature = "ml-dsa")]
            CertifyKeyCommand::Mldsa87(_) => CertifyKeyResponseHeader::Mldsa87,
        }
    }
}

#[cfg(feature = "p256")]
impl<'a> From<&'a CertifyKeyP256Cmd> for CertifyKeyCommand<'a> {
    fn from(value: &'a CertifyKeyP256Cmd) -> Self {
        CertifyKeyCommand::P256(value)
    }
}

#[cfg(feature = "p384")]
impl<'a> From<&'a CertifyKeyP384Cmd> for CertifyKeyCommand<'a> {
    fn from(value: &'a CertifyKeyP384Cmd) -> Self {
        CertifyKeyCommand::P384(value)
    }
}

#[cfg(feature = "ml-dsa")]
impl<'a> From<&'a CertifyKeyMldsa87Cmd> for CertifyKeyCommand<'a> {
    fn from(value: &'a CertifyKeyMldsa87Cmd) -> Self {
        CertifyKeyCommand::Mldsa87(value)
    }
}

impl CommandExecution for CertifyKeyCommand<'_> {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        self.certify(dpe, env, locality, out, false)
    }
}

impl CertifyKeyCommand<'_> {
    /// Certifies a key, deriving the CDI with `stable-cdi-derivation` instead of
    /// `dice-derivation` when `stable` is set.
    #[inline(never)]
    pub(super) fn certify(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
        stable: bool,
    ) -> Result<usize, DpeErrorCode> {
        let (handle, format, label) = match *self {
            #[cfg(feature = "p256")]
            CertifyKeyCommand::P256(cmd) => (&cmd.handle, cmd.format, cmd.label.as_slice()),
            #[cfg(feature = "p384")]
            CertifyKeyCommand::P384(cmd) => (&cmd.handle, cmd.format, cmd.label.as_slice()),
            #[cfg(feature = "ml-dsa")]
            CertifyKeyCommand::Mldsa87(cmd) => (&cmd.handle, cmd.format, cmd.label.as_slice()),
        };
        let idx = env.state().get_active_context_pos(handle, locality)?;
        let context = *env
            .state()
            .contexts
            .get(idx)
            .ok_or(DpeErrorCode::from(InternalErrorCode::ContextIndexOob))?;

        if format == Self::FORMAT_X509 {
            if !env.state().support.x509() {
                return Err(DpeErrorCode::ArgumentNotSupported);
            }
            if !context.allow_x509() {
                return Err(DpeErrorCode::InvalidArgument);
            }
        } else if format == Self::FORMAT_CSR && !env.state().support.csr() {
            return Err(DpeErrorCode::ArgumentNotSupported);
        }

        // Make sure the command is coming from the right locality.
        if context.locality != locality {
            return Err(DpeErrorCode::InvalidLocality);
        }

        cfg_if! {
            if #[cfg(feature = "cfi")] {
                cfi_assert!(format != Self::FORMAT_X509 || env.state().support.x509());
                cfi_assert!(format != Self::FORMAT_X509 || context.allow_x509());
                cfi_assert!(format != Self::FORMAT_CSR || env.state().support.csr());
                cfi_assert_eq(context.locality, locality);
            }
        }

        let profile = dpe.profile;
        let args = CreateDpeCertArgs {
            handle,
            locality,
            cdi_label: b"DPE",
            key_label: label,
            context: profile.key_context(),
            ueid: label,
            dice_extensions_are_critical: env
                .state()
                .flags
                .contains(DpeFlags::MARK_DICE_EXTENSIONS_CRITICAL),
            stable_cdi: stable,
        };

        let response_header = self.response_header();
        let hdr_size = response_header.hdr_size();
        let mut cert_view = OffsetResponseBuffer::new(out, hdr_size);
        // Single result slot, filled in place by the cert/CSR path, so only one
        // `CreateDpeCertResult` — and thus one `PubKey` — occupies this frame.
        let mut result = CreateDpeCertResult::zeroed(dpe.profile);
        Self::run_cert_format(format, &args, dpe, env, &mut cert_view, &mut result)?;

        #[allow(clippy::indexing_slicing)]
        let new_handle = {
            let mut ctx = env.state().contexts[idx];
            dpe.roll_onetime_use_handle(env, &mut ctx)?;
            env.state().contexts[idx] = ctx;
            ctx.handle
        };

        response_header.write_header(out, dpe, &result, new_handle)
    }
}

impl CertifyKeyCommand<'_> {
    fn run_cert_format(
        format: u32,
        args: &CreateDpeCertArgs,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        out: &mut dyn ResponseBuffer,
        out_result: &mut CreateDpeCertResult,
    ) -> Result<(), DpeErrorCode> {
        match format {
            Self::FORMAT_X509 => {
                cfg_if! {
                    if #[cfg(not(feature = "disable_x509"))] {
                        #[cfg(feature = "cfi")]
                        cfi_assert_eq(format, Self::FORMAT_X509);
                        create_dpe_cert(args, dpe, env, out, out_result)
                    } else {
                        Err(DpeErrorCode::ArgumentNotSupported)
                    }
                }
            }
            Self::FORMAT_CSR => {
                cfg_if! {
                    if #[cfg(not(feature = "disable_csr"))] {
                        #[cfg(feature = "cfi")]
                        cfi_assert_eq(format, Self::FORMAT_CSR);
                        crate::x509::create_dpe_csr(args, dpe, env, out, out_result)
                    } else {
                        Err(DpeErrorCode::ArgumentNotSupported)
                    }
                }
            }
            _ => Err(DpeErrorCode::InvalidArgument),
        }
    }
}

#[repr(C, align(4))]
#[derive(Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct CertifyKeyP256Cmd {
    pub handle: ContextHandle,
    pub flags: CertifyKeyFlags,
    pub format: u32,
    pub label: [u8; 32],
}

#[cfg(feature = "p256")]
impl CommandExecution for CertifyKeyP256Cmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        CertifyKeyCommand::from(self).execute_serialized(dpe, env, locality, out)
    }
}

#[repr(C, align(4))]
#[derive(Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct CertifyKeyP384Cmd {
    pub handle: ContextHandle,
    pub flags: CertifyKeyFlags,
    pub format: u32,
    pub label: [u8; 48],
}

impl Default for CertifyKeyP384Cmd {
    fn default() -> Self {
        Self {
            handle: ContextHandle::default(),
            flags: CertifyKeyFlags::empty(),
            format: 0,
            label: [0; 48],
        }
    }
}

#[cfg(feature = "p384")]
impl CommandExecution for CertifyKeyP384Cmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        CertifyKeyCommand::from(self).execute_serialized(dpe, env, locality, out)
    }
}

#[repr(C, align(4))]
#[allow(dead_code)]
#[derive(Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct CertifyKeyMldsa87Cmd {
    pub handle: ContextHandle,
    pub flags: CertifyKeyFlags,
    pub format: u32,
    pub label: [u8; 48],
}

impl Default for CertifyKeyMldsa87Cmd {
    fn default() -> Self {
        Self {
            handle: ContextHandle::default(),
            flags: CertifyKeyFlags::empty(),
            format: 0,
            label: [0; 48],
        }
    }
}

#[cfg(feature = "ml-dsa")]
impl CommandExecution for CertifyKeyMldsa87Cmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        CertifyKeyCommand::from(self).execute_serialized(dpe, env, locality, out)
    }
}

enum CertifyKeyResponseHeader {
    #[cfg(feature = "p256")]
    P256,
    #[cfg(feature = "p384")]
    P384,
    #[cfg(feature = "ml-dsa")]
    Mldsa87,
}

impl CertifyKeyResponseHeader {
    fn hdr_size(&self) -> usize {
        match self {
            #[cfg(feature = "p256")]
            Self::P256 => core::mem::size_of::<crate::response::CertifyKeyP256RespHdr>(),
            #[cfg(feature = "p384")]
            Self::P384 => core::mem::size_of::<crate::response::CertifyKeyP384RespHdr>(),
            #[cfg(feature = "ml-dsa")]
            Self::Mldsa87 => core::mem::size_of::<crate::response::CertifyKeyMldsa87RespHdr>(),
        }
    }

    fn write_header(
        &self,
        out: &mut dyn ResponseBuffer,
        dpe: &mut DpeInstance,
        result: &CreateDpeCertResult,
        new_handle: ContextHandle,
    ) -> Result<usize, DpeErrorCode> {
        let cert_size = result.cert_size;
        match (self, &result.pub_key) {
            #[cfg(feature = "p256")]
            (Self::P256, PubKey::Ecdsa(EcdsaPubKey::Ecdsa256(pk))) => {
                use crate::response::CertifyKeyP256RespHdr;
                let (pk_x, pk_y) = pk.as_slice();
                let hdr = CertifyKeyP256RespHdr {
                    resp_hdr: dpe.response_hdr(DpeErrorCode::NoError),
                    new_context_handle: new_handle,
                    derived_pubkey_x: *pk_x,
                    derived_pubkey_y: *pk_y,
                    cert_size,
                };
                out.write_at(0, hdr.as_bytes())
                    .map_err(|_| DpeErrorCode::InvalidResponseBuf)
            }
            #[cfg(feature = "p384")]
            (Self::P384, PubKey::Ecdsa(EcdsaPubKey::Ecdsa384(pk))) => {
                use crate::response::CertifyKeyP384RespHdr;
                let (pk_x, pk_y) = pk.as_slice();
                let hdr = CertifyKeyP384RespHdr {
                    resp_hdr: dpe.response_hdr(DpeErrorCode::NoError),
                    new_context_handle: new_handle,
                    derived_pubkey_x: *pk_x,
                    derived_pubkey_y: *pk_y,
                    cert_size,
                };
                out.write_at(0, hdr.as_bytes())
                    .map_err(|_| DpeErrorCode::InvalidResponseBuf)
            }
            #[cfg(feature = "ml-dsa")]
            (Self::Mldsa87, PubKey::Mldsa(caliptra_dpe_crypto::ml_dsa::MldsaPublicKey(pubkey))) => {
                // The stack space of the MLDSA operations are constrained, especially on the 1.x
                // Core implementation.  As such, utilize a hand-written serialization of the
                // RespHdr to avoid allocating the full struct on the stack, including an expensive
                // MLDSA Public Key.
                use crate::response::CertifyKeyMldsa87RespHdr;
                use core::mem::offset_of;

                const RESP_HDR_OFFSET: usize = offset_of!(CertifyKeyMldsa87RespHdr, resp_hdr);
                const HANDLE_OFFSET: usize =
                    offset_of!(CertifyKeyMldsa87RespHdr, new_context_handle);
                const PUB_OFFSET: usize = offset_of!(CertifyKeyMldsa87RespHdr, pubkey);
                const CERT_SIZE_OFFSET: usize = offset_of!(CertifyKeyMldsa87RespHdr, cert_size);

                const _: () = assert!(
                    CERT_SIZE_OFFSET + size_of::<u32>() == size_of::<CertifyKeyMldsa87RespHdr>()
                );

                out.write_at(
                    RESP_HDR_OFFSET,
                    dpe.response_hdr(DpeErrorCode::NoError).as_bytes(),
                )
                .map_err(|_| DpeErrorCode::InvalidResponseBuf)?;
                out.write_at(HANDLE_OFFSET, new_handle.as_bytes())
                    .map_err(|_| DpeErrorCode::InvalidResponseBuf)?;
                out.write_at(PUB_OFFSET, pubkey)
                    .map_err(|_| DpeErrorCode::InvalidResponseBuf)?;
                out.write_at(CERT_SIZE_OFFSET, &cert_size.to_le_bytes())
                    .map_err(|_| DpeErrorCode::InvalidResponseBuf)
            }
            _ => Err(DpeErrorCode::InvalidArgument),
        }?;

        Ok(self.hdr_size() + cert_size as usize)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    use crate::commands::CertifyKeyMldsa87Cmd as CertifyKeyCmd;
    #[cfg(all(feature = "p256", not(feature = "p384")))]
    use crate::commands::CertifyKeyP256Cmd as CertifyKeyCmd;
    #[cfg(feature = "p384")]
    use crate::commands::CertifyKeyP384Cmd as CertifyKeyCmd;
    use crate::{
        commands::{Command, CommandHdr, DeriveContextCmd, DeriveContextFlags, InitCtxCmd},
        dpe_instance::tests::{DPE_PROFILE, SIMULATION_HANDLE, TEST_LOCALITIES},
        response::{CertifyKeyResp, Response},
        support::Support,
        tci::TciMeasurement,
        test_env,
        x509::{tests::TcbInfo, DirectoryString, Name},
        AlignedBuf, State, MAX_HANDLES, TCI_SIZE,
    };
    use caliptra_cfi_lib::CfiCounter;
    use caliptra_dpe_crypto::artifacts;
    #[cfg(any(feature = "p256", feature = "p384"))]
    use caliptra_dpe_crypto::ecdsa::EcdsaPub;
    #[cfg(feature = "ml-dsa")]
    use caliptra_dpe_crypto::ml_dsa::{MldsaAlgorithm, MldsaPublicKey};
    use caliptra_dpe_crypto::{ecdsa::EcdsaAlgorithm, PubKey, SignatureAlgorithm};
    use cms::{
        content_info::{CmsVersion, ContentInfo},
        signed_data::{SignedData, SignerIdentifier},
    };
    use der::{Decode, Encode};
    #[cfg(feature = "ml-dsa")]
    use ml_dsa::EncodedSignature;
    use openssl::{
        bn::BigNum,
        ec::{EcGroup, EcKey},
        ecdsa::EcdsaSig,
        nid::*,
    };
    use spki::ObjectIdentifier;
    use std::str;
    use x509_parser::nom::Parser;
    use x509_parser::oid_registry::asn1_rs::oid;
    use x509_parser::prelude::public_key::PublicKey;
    use x509_parser::prelude::X509CertificateParser;
    use x509_parser::prelude::X509CertificationRequest;
    use x509_parser::prelude::*;
    use zerocopy::IntoBytes;

    const TEST_CERTIFY_KEY_CMD: CertifyKeyCmd = CertifyKeyCmd {
        handle: SIMULATION_HANDLE,
        flags: CertifyKeyFlags(0x1234_5678),
        label: [0xaa; DPE_PROFILE.hash_size()],
        format: CertifyKeyCommand::FORMAT_X509,
    };

    #[test]
    fn test_deserialize_certify_key() {
        use core::mem::size_of;
        CfiCounter::reset_for_test();
        let header = CommandHdr::new(DPE_PROFILE, Command::CERTIFY_KEY);
        let mut buf = AlignedBuf::<{ size_of::<CommandHdr>() + size_of::<CertifyKeyCmd>() }>::new();
        let command = buf.as_mut_bytes();
        command[..size_of::<CommandHdr>()].copy_from_slice(header.as_bytes());
        command[size_of::<CommandHdr>()..][..size_of::<CertifyKeyCmd>()]
            .copy_from_slice(TEST_CERTIFY_KEY_CMD.as_bytes());
        assert_eq!(
            Ok(Command::CertifyKey(CertifyKeyCommand::from(
                &TEST_CERTIFY_KEY_CMD
            ))),
            Command::deserialize(DPE_PROFILE, command)
        );
    }

    #[test]
    fn test_certify_key_x509() {
        for mark_dice_extensions_critical in [true, false] {
            CfiCounter::reset_for_test();
            let flags = {
                let mut flags = DpeFlags::empty();
                flags.set(
                    DpeFlags::MARK_DICE_EXTENSIONS_CRITICAL,
                    mark_dice_extensions_critical,
                );
                flags
            };
            let mut state = State::new(Support::X509, flags);
            test_env!(env, &mut state);
            let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

            let init_resp = match InitCtxCmd::new_use_default()
                .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
                .unwrap()
            {
                Response::InitCtx(resp) => resp,
                _ => panic!("Incorrect return type."),
            };
            let certify_cmd = CertifyKeyCmd {
                handle: init_resp.handle,
                flags: CertifyKeyFlags::empty(),
                label: [0; DPE_PROFILE.hash_size()],
                format: CertifyKeyCommand::FORMAT_X509,
            };

            let certify_resp = match CertifyKeyCommand::from(&certify_cmd)
                .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
                .unwrap()
            {
                Response::CertifyKey(resp) => resp,
                _ => panic!("Wrong response type."),
            };
            let cert = certify_resp.cert().unwrap();
            assert_ne!(cert.len(), 0);

            let mut parser = X509CertificateParser::new().with_deep_parse_extensions(true);
            match parser.parse(cert) {
                Ok((_, cert)) => {
                    assert_eq!(cert.version(), X509Version::V3);
                    for ext in cert.iter_extensions() {
                        if ext.parsed_extension().unsupported() {
                            assert_eq!(ext.critical, mark_dice_extensions_critical);
                        }
                    }
                }
                Err(e) => panic!("x509 parsing failed: {:?}", e),
            };
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    // TODO https://github.com/chipsalliance/caliptra-dpe/issues/450
    fn test_certify_key_csr() {
        // Verify that certify_key csr DICE extensions criticality matches the dpe_instance.
        for mark_dice_extensions_critical in [true, false] {
            CfiCounter::reset_for_test();
            let flags = {
                let mut flags = DpeFlags::empty();
                flags.set(
                    DpeFlags::MARK_DICE_EXTENSIONS_CRITICAL,
                    mark_dice_extensions_critical,
                );
                flags
            };
            let mut state = State::new(Support::CSR, flags);
            test_env!(env, &mut state);
            let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

            let init_resp = match InitCtxCmd::new_use_default()
                .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
                .unwrap()
            {
                Response::InitCtx(resp) => resp,
                _ => panic!("Incorrect return type."),
            };
            let certify_cmd = CertifyKeyCmd {
                handle: init_resp.handle,
                flags: CertifyKeyFlags::empty(),
                label: [0; DPE_PROFILE.hash_size()],
                format: CertifyKeyCommand::FORMAT_CSR,
            };

            let certify_resp = match CertifyKeyCommand::from(&certify_cmd)
                .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
                .unwrap()
            {
                Response::CertifyKey(resp) => resp,
                _ => panic!("Wrong response type."),
            };
            let cert = certify_resp.cert().unwrap();
            assert_ne!(cert.len(), 0);

            // parse CMS ContentInfo
            let content_info = ContentInfo::from_der(cert).unwrap();
            // parse SignedData
            let mut signed_data =
                SignedData::from_der(&content_info.content.to_der().unwrap()).unwrap();
            assert_eq!(signed_data.version, CmsVersion::V1);

            // optional field certificates is not populated
            assert!(signed_data.certificates.is_none());
            // optional field crls is not populated
            assert!(signed_data.crls.is_none());

            // validate hash algorithm OID
            assert_eq!(signed_data.digest_algorithms.len(), 1);
            let digest_alg = &signed_data.digest_algorithms.get(0).unwrap();
            let hash_alg_oid = match DPE_PROFILE.alg() {
                SignatureAlgorithm::Ecdsa(EcdsaAlgorithm::Bit256) => "2.16.840.1.101.3.4.2.1",
                SignatureAlgorithm::Ecdsa(EcdsaAlgorithm::Bit384) => "2.16.840.1.101.3.4.2.2",
                #[cfg(feature = "ml-dsa")]
                SignatureAlgorithm::Mldsa(MldsaAlgorithm::Mldsa87) => "2.16.840.1.101.3.4.2.2",
            };
            assert_eq!(digest_alg.oid, ObjectIdentifier::new_unwrap(hash_alg_oid));

            // validate signer infos
            let signer_infos = signed_data.signer_infos.0;
            // ensure there is only 1 signer info
            assert_eq!(signer_infos.len(), 1);
            let signer_info = signer_infos.get(0).unwrap();
            assert_eq!(signer_info.version, CmsVersion::V1);

            // optional field signed_attrs is not populated
            assert!(signer_info.signed_attrs.is_none());

            // optional field unsigned_attrs is not populated
            assert!(signer_info.unsigned_attrs.is_none());

            // validate hash algorithm OID
            assert!(signer_info
                .digest_alg
                .assert_algorithm_oid(ObjectIdentifier::new_unwrap(hash_alg_oid))
                .is_ok());

            // validate signature algorithm OID
            let sig_alg_oid = match DPE_PROFILE.alg() {
                SignatureAlgorithm::Ecdsa(EcdsaAlgorithm::Bit256) => "1.2.840.10045.4.3.2",
                SignatureAlgorithm::Ecdsa(EcdsaAlgorithm::Bit384) => "1.2.840.10045.4.3.3",
                #[cfg(feature = "ml-dsa")]
                SignatureAlgorithm::Mldsa(MldsaAlgorithm::Mldsa87) => "2.16.840.1.101.3.4.3.19",
            };
            assert_eq!(
                signer_info.signature_algorithm.oid,
                ObjectIdentifier::new_unwrap(sig_alg_oid)
            );

            // validate signer identifier
            let sid = &signer_info.sid;
            match sid {
                SignerIdentifier::IssuerAndSerialNumber(issuer_and_serial_number) => {
                    let cert_serial_number = &issuer_and_serial_number.serial_number;
                    let cert_issuer_name = &issuer_and_serial_number.issuer.to_der().unwrap();

                    let caliptra_dpe_platform::SignerIdentifier::IssuerAndSerialNumber {
                        issuer_name,
                        serial_number,
                    } = env.platform.get_signer_identifier().unwrap()
                    else {
                        panic!("Error: Signer Identifier is not IssuerAndSerialNumber in default platform!")
                    };

                    assert_eq!(serial_number.as_bytes(), cert_serial_number.as_bytes());
                    assert_eq!(issuer_name.as_bytes(), cert_issuer_name.as_bytes())
                }
                _ => panic!("Error: Signer Identifier is not IssuerAndSerialNumber!"),
            };

            // parse encapsulated content info
            let econtent_info = &mut signed_data.encap_content_info;
            assert_eq!(
                econtent_info.econtent_type.to_string(),
                "1.2.840.113549.1.7.1"
            );
            // skip first 4 explicit encoding bytes
            let econtent = &econtent_info.econtent.as_mut().unwrap().to_der().unwrap()[4..];

            // validate csr
            let (_, csr) = X509CertificationRequest::from_der(econtent).unwrap();
            let cri = csr.certification_request_info;
            assert_eq!(cri.version.0, 0);
            assert_eq!(
                csr.signature_algorithm.algorithm.to_id_string(),
                sig_alg_oid
            );

            let csr_digest = env.crypto.hash(econtent).unwrap();

            match DPE_PROFILE.alg() {
                SignatureAlgorithm::Ecdsa(algorithm) => {
                    let priv_key = match algorithm {
                        EcdsaAlgorithm::Bit256 => {
                            EcKey::private_key_from_der(artifacts::KEY_P256_DER)
                        }
                        EcdsaAlgorithm::Bit384 => {
                            EcKey::private_key_from_der(artifacts::KEY_P384_DER)
                        }
                    }
                    .unwrap();
                    let curve = match algorithm {
                        EcdsaAlgorithm::Bit256 => Nid::X9_62_PRIME256V1,
                        EcdsaAlgorithm::Bit384 => Nid::SECP384R1,
                    };
                    let group = &EcGroup::from_curve_name(curve).unwrap();
                    let alias_key = EcKey::from_public_key(group, priv_key.public_key()).unwrap();
                    let csr_sig = EcdsaSig::from_der(signer_info.signature.as_bytes()).unwrap();
                    assert!(csr_sig.verify(csr_digest.as_slice(), &alias_key).unwrap());

                    // validate certification request info signature
                    let cri_sig = EcdsaSig::from_der(csr.signature_value.data.as_ref()).unwrap();

                    // validate certification request info subject pki
                    let PublicKey::EC(ec_point) = cri.subject_pki.parsed().unwrap() else {
                        panic!("Error: Failed to parse public key correctly.");
                    };
                    let pub_key_der = ec_point.data();
                    // skip first 0x04 der encoding byte
                    let x = BigNum::from_slice(&pub_key_der[1..DPE_PROFILE.ecc_int_size() + 1])
                        .unwrap();
                    let y =
                        BigNum::from_slice(&pub_key_der[DPE_PROFILE.ecc_int_size() + 1..]).unwrap();
                    let pub_key = EcKey::from_public_key_affine_coordinates(group, &x, &y).unwrap();

                    let cri_digest = env.crypto.hash(cri.raw).unwrap();
                    assert!(cri_sig.verify(cri_digest.as_slice(), &pub_key).unwrap());
                }
                #[cfg(feature = "ml-dsa")]
                SignatureAlgorithm::Mldsa(MldsaAlgorithm::Mldsa87) => {
                    // TODO Replace RustCrypto with OpenSSL.
                    //      See https://github.com/rust-openssl/rust-openssl/pull/2405
                    //      for the current state of ml-dsa OpenSSL bindings.
                    use ml_dsa::signature::Keypair;
                    use pkcs8::DecodePrivateKey;
                    let key: ml_dsa::SigningKey<ml_dsa::MlDsa87> =
                        ml_dsa::SigningKey::from_pkcs8_der(artifacts::KEY_MLDSA_87_DER)
                            .expect("Error decoding ML-DSA private key");

                    info!(
                        "CSR signature length: {}",
                        signer_info.signature.as_bytes().len()
                    );
                    let sig = signer_info.signature.as_bytes();
                    let sig_bytes = EncodedSignature::<ml_dsa::MlDsa87>::try_from(sig).unwrap();
                    let csr_sig: ml_dsa::Signature<ml_dsa::MlDsa87> =
                        ml_dsa::Signature::decode(&sig_bytes).expect("Error decoding signature");

                    // Verify the csr signature
                    use ml_dsa::signature::Verifier;
                    assert!(key.verifying_key().verify(econtent, &csr_sig).is_ok());

                    // validate certification request info signature
                    let sig_bytes = EncodedSignature::<ml_dsa::MlDsa87>::try_from(
                        csr.signature_value.data.as_ref(),
                    )
                    .unwrap();
                    let cri_sig: ml_dsa::Signature<ml_dsa::MlDsa87> =
                        ml_dsa::Signature::decode(&sig_bytes)
                            .expect("Error decoding csr info signature");

                    // validate certification request info subject pki
                    let PublicKey::Unknown(ml_dsa_ver_key) = cri.subject_pki.parsed().unwrap()
                    else {
                        panic!("Error: Failed to parse public key correctly.");
                    };
                    let encoded_ver_key =
                        ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(ml_dsa_ver_key)
                            .unwrap();
                    let subject_pki: ml_dsa::VerifyingKey<ml_dsa::MlDsa87> =
                        ml_dsa::VerifyingKey::decode(&encoded_ver_key);

                    assert!(subject_pki.verify(cri.raw, &cri_sig).is_ok());
                }
            }

            // validate subject_name
            let mut subj_serial = [0u8; DPE_PROFILE.hash_size() * 2];
            let pub_key = match certify_resp {
                #[cfg(feature = "p256")]
                CertifyKeyResp::P256(r) => PubKey::Ecdsa(
                    EcdsaPub::from_slice(&r.header.derived_pubkey_x, &r.header.derived_pubkey_y)
                        .into(),
                ),
                #[cfg(feature = "p384")]
                CertifyKeyResp::P384(r) => PubKey::Ecdsa(
                    EcdsaPub::from_slice(&r.header.derived_pubkey_x, &r.header.derived_pubkey_y)
                        .into(),
                ),
                #[cfg(feature = "ml-dsa")]
                CertifyKeyResp::Mldsa87(r) => {
                    PubKey::Mldsa(MldsaPublicKey::from_slice(&r.header.pubkey))
                }
            };
            env.crypto
                .get_pubkey_serial(&pub_key, &mut subj_serial)
                .unwrap();
            let truncated_subj_serial = &subj_serial[..64];
            let subject_name = Name {
                cn: DirectoryString::PrintableString(b"DPE Leaf"),
                serial: DirectoryString::PrintableString(truncated_subj_serial),
            };
            let expected_subject_name = format!(
                "CN={}, serialNumber={}",
                str::from_utf8(subject_name.cn.bytes()).unwrap(),
                str::from_utf8(subject_name.serial.bytes()).unwrap()
            );
            let actual_subject_name = cri.subject.to_string_with_registry(oid_registry()).unwrap();
            assert_eq!(expected_subject_name, actual_subject_name);

            // validate attributes/extensions
            let attributes = cri.attributes();
            assert_eq!(attributes.len(), 1);
            let attribute = attributes[0].parsed_attribute();
            let ParsedCriAttribute::ExtensionRequest(extension_req) = attribute else {
                panic!(
                    "Error: Certification Request Info does not have the Extension Request attribute!"
                );
            };
            for extension in &extension_req.extensions {
                match extension.parsed_extension() {
                    ParsedExtension::BasicConstraints(basic_constraints) => {
                        assert!(!basic_constraints.ca);
                        assert!(extension.critical);
                    }
                    ParsedExtension::KeyUsage(key_usage) => {
                        assert!(KeyUsage::digital_signature(key_usage));
                        assert!(!KeyUsage::key_cert_sign(key_usage));
                        assert!(extension.critical);
                    }
                    ParsedExtension::ExtendedKeyUsage(extended_key_usage) => {
                        // Expect tcg-dice-kp-eca OID (2.23.133.5.4.100.9)
                        assert_eq!(extended_key_usage.other, [oid!(2.23.133 .5 .4 .100 .9)]);
                        assert!(extension.critical);
                    }
                    ParsedExtension::UnsupportedExtension { oid } => {
                        // Must be a UEID or MultiTcbInfo extension
                        if *oid != oid!(2.23.133 .5 .4 .5) && *oid != oid!(2.23.133 .5 .4 .4) {
                            panic!("Error: Unparsed extension has unexpected OID: {:?}", oid);
                        }
                        assert_eq!(extension.critical, mark_dice_extensions_critical);
                    }
                    _ => panic!(
                        "Error: Unexpected extension found {:?}",
                        extension.parsed_extension()
                    ),
                };
            }
        }
    }

    #[test]
    fn test_certify_key_order() {
        CfiCounter::reset_for_test();
        let mut state = State::new(Support::X509 | Support::AUTO_INIT, DpeFlags::empty());
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        // Derive context twice with different types
        let derive_cmd = DeriveContextCmd {
            handle: ContextHandle::default(),
            data: TciMeasurement([1; TCI_SIZE]),
            flags: DeriveContextFlags::MAKE_DEFAULT | DeriveContextFlags::INPUT_ALLOW_X509,
            tci_type: 1,
            target_locality: 0,
            svn: 0,
        };

        derive_cmd
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap();

        let certify_cmd = CertifyKeyCmd {
            handle: ContextHandle::default(),
            flags: CertifyKeyFlags(0),
            label: [0; DPE_PROFILE.hash_size()],
            format: CertifyKeyCommand::FORMAT_X509,
        };

        let certify_resp = match CertifyKeyCommand::from(&certify_cmd)
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap()
        {
            Response::CertifyKey(resp) => resp,
            _ => panic!("Wrong response type."),
        };

        let mut parser = X509CertificateParser::new().with_deep_parse_extensions(true);
        let (_, cert) = parser.parse(certify_resp.cert().unwrap()).unwrap();

        let multi_tcb_info = cert
            .get_extension_unique(&oid!(2.23.133 .5 .4 .5))
            .unwrap()
            .unwrap();
        let mut parsed_tcb_infos =
            asn1::parse_single::<asn1::SequenceOf<TcbInfo>>(multi_tcb_info.value).unwrap();

        let first = parsed_tcb_infos.next().unwrap();
        let second = parsed_tcb_infos.next().unwrap();

        assert_eq!(first.tci_type.unwrap(), &[0, 0, 0, 0]);
        assert_eq!(second.tci_type.unwrap(), &[1, 0, 0, 0]);
        assert!(parsed_tcb_infos.next().is_none());
    }

    #[test]
    fn test_max_tcis_certify_key_x509() {
        CfiCounter::reset_for_test();
        let mut state = State::new(Support::X509 | Support::AUTO_INIT, DpeFlags::empty());
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        // Derive context MAX_HANDLES times. The first was already created by auto-init.
        for _ in 0..MAX_HANDLES - 1 {
            let derive_cmd = DeriveContextCmd {
                flags: DeriveContextFlags::MAKE_DEFAULT | DeriveContextFlags::INPUT_ALLOW_X509,
                ..Default::default()
            };

            derive_cmd.execute(&mut dpe, &mut env, 0).unwrap();
        }

        // Now certify the last derived context
        let certify_cmd = CertifyKeyCmd {
            format: CertifyKeyCommand::FORMAT_X509,
            ..Default::default()
        };

        let Response::CertifyKey(certify_resp) = CertifyKeyCommand::from(&certify_cmd)
            .execute(&mut dpe, &mut env, 0)
            .unwrap()
        else {
            panic!("Wrong response type.");
        };

        let mut parser = X509CertificateParser::new().with_deep_parse_extensions(true);
        let (_, cert) = parser.parse(certify_resp.cert().unwrap()).unwrap();

        let multi_tcb_info = cert
            .get_extension_unique(&oid!(2.23.133 .5 .4 .5))
            .unwrap()
            .unwrap();
        let mut parsed_tcb_infos =
            asn1::parse_single::<asn1::SequenceOf<TcbInfo>>(multi_tcb_info.value).unwrap();

        // Verify we have MAX_HANDLES TCB infos
        for _ in 0..MAX_HANDLES {
            let tcb_info = parsed_tcb_infos.next().unwrap();
            assert_eq!(tcb_info.tci_type.unwrap(), &0_u32.to_le_bytes());
        }
        assert!(parsed_tcb_infos.next().is_none());
    }

    #[test]
    fn test_max_tcis_certify_key_csr() {
        CfiCounter::reset_for_test();
        let mut state = State::new(
            Support::X509 | Support::AUTO_INIT | Support::CSR,
            DpeFlags::empty(),
        );
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        // Derive context MAX_HANDLES times. The first was already created by auto-init.
        for _ in 0..MAX_HANDLES - 1 {
            let derive_cmd = DeriveContextCmd {
                flags: DeriveContextFlags::MAKE_DEFAULT,
                ..Default::default()
            };

            derive_cmd.execute(&mut dpe, &mut env, 0).unwrap();
        }

        // Now certify the last derived context
        let certify_cmd = CertifyKeyCmd {
            format: CertifyKeyCommand::FORMAT_CSR,
            ..Default::default()
        };

        let Response::CertifyKey(_) = CertifyKeyCommand::from(&certify_cmd)
            .execute(&mut dpe, &mut env, 0)
            .unwrap()
        else {
            panic!("Wrong response type.");
        };
    }
}
