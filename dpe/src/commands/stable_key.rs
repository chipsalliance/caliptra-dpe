// Licensed under the Apache-2.0 license.

//! CertifyStableKey (0x80000001) and SignStableKey (0x80000002) are vendor commands that behave
//! like CertifyKey and Sign, except that the key is derived from the stable CDI of
//! `stable-cdi-derivation` instead of the CDI of `dice-derivation`.
//!
//! The Stable SVN of every node in the Context TCB is that node's SVN. Per-node SVN overrides
//! (`SVN_OVERRIDES`) are part of the ABI but not supported.

use super::{
    CertifyKeyCommand, CertifyKeyP256Cmd, CertifyKeyP384Cmd, CommandExecution, SignCommand,
    SignP256Cmd, SignP384Cmd,
};
use crate::{
    dpe_instance::{CdiVariant, DpeEnv, DpeInstance},
    error::DpeErrorCode,
    DpeProfile,
};
#[cfg(feature = "cfi")]
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_dpe_response_buffer::ResponseBuffer;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

#[cfg(feature = "ml-dsa")]
use super::{
    sign::{SignFlags, SignMldsa87Header, MLDSA87_RAW_MAX_SIZE},
    CertifyKeyMldsa87Cmd, SignMldsa87Cmd, SignMldsa87RawCmd,
};

pub const MAX_SVN_OVERRIDES: usize = 8;

#[repr(C, align(4))]
#[derive(Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct SvnOverride {
    pub tci_type: u32,
    pub stable_svn: u32,
}

#[repr(C, align(4))]
#[derive(Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct SvnOverrides {
    /// Number of valid entries in `overrides`.
    pub count: u32,
    pub overrides: [SvnOverride; MAX_SVN_OVERRIDES],
}

impl SvnOverrides {
    fn reject_overrides(&self) -> Result<(), DpeErrorCode> {
        if self.count as usize > MAX_SVN_OVERRIDES {
            return Err(DpeErrorCode::InvalidArgument);
        }
        if self.count != 0 {
            return Err(DpeErrorCode::ArgumentNotSupported);
        }
        Ok(())
    }
}

/// Defines a CertifyKey or Sign command followed by the SVN override list.
macro_rules! stable_key_cmd {
    ($name:ident, $base:ty) => {
        #[repr(C, align(4))]
        #[derive(Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
        pub struct $name {
            pub cmd: $base,
            pub svn_overrides: SvnOverrides,
        }
    };
}

stable_key_cmd!(CertifyStableKeyP256Cmd, CertifyKeyP256Cmd);
stable_key_cmd!(CertifyStableKeyP384Cmd, CertifyKeyP384Cmd);
#[cfg(feature = "ml-dsa")]
stable_key_cmd!(CertifyStableKeyMldsa87Cmd, CertifyKeyMldsa87Cmd);
stable_key_cmd!(SignStableKeyP256Cmd, SignP256Cmd);
stable_key_cmd!(SignStableKeyP384Cmd, SignP384Cmd);
#[cfg(feature = "ml-dsa")]
stable_key_cmd!(SignStableKeyMldsa87Cmd, SignMldsa87Cmd);
#[cfg(feature = "ml-dsa")]
stable_key_cmd!(SignStableKeyMldsa87RawCmd, SignMldsa87RawCmd);

fn parse<T: FromBytes + KnownLayout + Immutable>(bytes: &[u8]) -> Result<&T, DpeErrorCode> {
    let (cmd, _remaining_bytes) =
        T::ref_from_prefix(bytes).map_err(|_| DpeErrorCode::InvalidArgument)?;
    Ok(cmd)
}

fn check_stable_identity_supported(env: &mut dyn DpeEnv) -> Result<(), DpeErrorCode> {
    if !env.state().support.stable_identity() {
        return Err(DpeErrorCode::ArgumentNotSupported);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum CertifyStableKeyCommand<'a> {
    #[cfg(feature = "p256")]
    P256(&'a CertifyStableKeyP256Cmd),
    #[cfg(feature = "p384")]
    P384(&'a CertifyStableKeyP384Cmd),
    #[cfg(feature = "ml-dsa")]
    Mldsa87(&'a CertifyStableKeyMldsa87Cmd),
}

impl<'a> CertifyStableKeyCommand<'a> {
    pub fn deserialize(
        profile: DpeProfile,
        bytes: &'a [u8],
    ) -> Result<CertifyStableKeyCommand<'a>, DpeErrorCode> {
        match profile {
            #[cfg(feature = "p256")]
            DpeProfile::P256Sha256 => Ok(CertifyStableKeyCommand::P256(parse(bytes)?)),
            #[cfg(feature = "p384")]
            DpeProfile::P384Sha384 => Ok(CertifyStableKeyCommand::P384(parse(bytes)?)),
            #[cfg(feature = "ml-dsa")]
            DpeProfile::Mldsa87 => Ok(CertifyStableKeyCommand::Mldsa87(parse(bytes)?)),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            #[cfg(feature = "p256")]
            CertifyStableKeyCommand::P256(cmd) => cmd.as_bytes(),
            #[cfg(feature = "p384")]
            CertifyStableKeyCommand::P384(cmd) => cmd.as_bytes(),
            #[cfg(feature = "ml-dsa")]
            CertifyStableKeyCommand::Mldsa87(cmd) => cmd.as_bytes(),
        }
    }

    fn certify_key(&self) -> CertifyKeyCommand<'a> {
        match *self {
            #[cfg(feature = "p256")]
            CertifyStableKeyCommand::P256(cmd) => CertifyKeyCommand::P256(&cmd.cmd),
            #[cfg(feature = "p384")]
            CertifyStableKeyCommand::P384(cmd) => CertifyKeyCommand::P384(&cmd.cmd),
            #[cfg(feature = "ml-dsa")]
            CertifyStableKeyCommand::Mldsa87(cmd) => CertifyKeyCommand::Mldsa87(&cmd.cmd),
        }
    }

    fn svn_overrides(&self) -> &SvnOverrides {
        match self {
            #[cfg(feature = "p256")]
            CertifyStableKeyCommand::P256(cmd) => &cmd.svn_overrides,
            #[cfg(feature = "p384")]
            CertifyStableKeyCommand::P384(cmd) => &cmd.svn_overrides,
            #[cfg(feature = "ml-dsa")]
            CertifyStableKeyCommand::Mldsa87(cmd) => &cmd.svn_overrides,
        }
    }
}

impl CommandExecution for CertifyStableKeyCommand<'_> {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        check_stable_identity_supported(env)?;
        self.svn_overrides().reject_overrides()?;

        let cmd = self.certify_key();
        if cmd.format() != CertifyKeyCommand::FORMAT_X509 {
            return Err(DpeErrorCode::InvalidArgument);
        }

        cmd.certify(dpe, env, locality, out, CdiVariant::Stable)
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SignStableKeyCommand<'a> {
    #[cfg(feature = "p256")]
    P256(&'a SignStableKeyP256Cmd),
    #[cfg(feature = "p384")]
    P384(&'a SignStableKeyP384Cmd),
    #[cfg(feature = "ml-dsa")]
    Mldsa87(&'a SignStableKeyMldsa87Cmd),
    #[cfg(feature = "ml-dsa")]
    Mldsa87Raw(&'a SignStableKeyMldsa87RawCmd),
}

impl<'a> SignStableKeyCommand<'a> {
    pub fn deserialize(
        profile: DpeProfile,
        bytes: &'a [u8],
    ) -> Result<SignStableKeyCommand<'a>, DpeErrorCode> {
        match profile {
            #[cfg(feature = "p256")]
            DpeProfile::P256Sha256 => Ok(SignStableKeyCommand::P256(parse(bytes)?)),
            #[cfg(feature = "p384")]
            DpeProfile::P384Sha384 => Ok(SignStableKeyCommand::P384(parse(bytes)?)),
            #[cfg(feature = "ml-dsa")]
            DpeProfile::Mldsa87 => Self::deserialize_mldsa87(bytes),
        }
    }

    #[cfg(feature = "ml-dsa")]
    fn deserialize_mldsa87(bytes: &'a [u8]) -> Result<SignStableKeyCommand<'a>, DpeErrorCode> {
        // Only need the prefix to inspect the flags.
        let header = SignMldsa87Header::ref_from_prefix(bytes)
            .map_err(|_| DpeErrorCode::InvalidArgument)?
            .0;

        if header.flags.contains(SignFlags::IS_RAW) {
            let cmd: &SignStableKeyMldsa87RawCmd = parse(bytes)?;
            if cmd.cmd.size as usize > MLDSA87_RAW_MAX_SIZE {
                return Err(DpeErrorCode::InvalidArgument);
            }
            Ok(SignStableKeyCommand::Mldsa87Raw(cmd))
        } else {
            Ok(SignStableKeyCommand::Mldsa87(parse(bytes)?))
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            #[cfg(feature = "p256")]
            SignStableKeyCommand::P256(cmd) => cmd.as_bytes(),
            #[cfg(feature = "p384")]
            SignStableKeyCommand::P384(cmd) => cmd.as_bytes(),
            #[cfg(feature = "ml-dsa")]
            SignStableKeyCommand::Mldsa87(cmd) => cmd.as_bytes(),
            #[cfg(feature = "ml-dsa")]
            SignStableKeyCommand::Mldsa87Raw(cmd) => cmd.as_bytes(),
        }
    }

    fn sign(&self) -> SignCommand<'a> {
        match *self {
            #[cfg(feature = "p256")]
            SignStableKeyCommand::P256(cmd) => SignCommand::P256(&cmd.cmd),
            #[cfg(feature = "p384")]
            SignStableKeyCommand::P384(cmd) => SignCommand::P384(&cmd.cmd),
            #[cfg(feature = "ml-dsa")]
            SignStableKeyCommand::Mldsa87(cmd) => SignCommand::Mldsa87(&cmd.cmd),
            #[cfg(feature = "ml-dsa")]
            SignStableKeyCommand::Mldsa87Raw(cmd) => SignCommand::Mldsa87Raw(&cmd.cmd),
        }
    }

    fn svn_overrides(&self) -> &SvnOverrides {
        match self {
            #[cfg(feature = "p256")]
            SignStableKeyCommand::P256(cmd) => &cmd.svn_overrides,
            #[cfg(feature = "p384")]
            SignStableKeyCommand::P384(cmd) => &cmd.svn_overrides,
            #[cfg(feature = "ml-dsa")]
            SignStableKeyCommand::Mldsa87(cmd) => &cmd.svn_overrides,
            #[cfg(feature = "ml-dsa")]
            SignStableKeyCommand::Mldsa87Raw(cmd) => &cmd.svn_overrides,
        }
    }
}

impl CommandExecution for SignStableKeyCommand<'_> {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        check_stable_identity_supported(env)?;
        self.svn_overrides().reject_overrides()?;
        self.sign()
            .sign_with(dpe, env, locality, out, CdiVariant::Stable)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    #[cfg(any(feature = "p256", feature = "p384"))]
    use crate::commands::tests::TEST_DIGEST;
    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    use crate::commands::{CertifyKeyMldsa87Cmd as CertifyKeyCmd, SignMldsa87Cmd as SignCmd};
    #[cfg(all(feature = "p256", not(feature = "p384")))]
    use crate::commands::{CertifyKeyP256Cmd as CertifyKeyCmd, SignP256Cmd as SignCmd};
    #[cfg(feature = "p384")]
    use crate::commands::{CertifyKeyP384Cmd as CertifyKeyCmd, SignP384Cmd as SignCmd};
    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    use crate::commands::{
        CertifyStableKeyMldsa87Cmd as CertifyStableKeyCmd,
        SignStableKeyMldsa87Cmd as SignStableKeyCmd,
    };
    #[cfg(all(feature = "p256", not(feature = "p384")))]
    use crate::commands::{
        CertifyStableKeyP256Cmd as CertifyStableKeyCmd, SignStableKeyP256Cmd as SignStableKeyCmd,
    };
    #[cfg(feature = "p384")]
    use crate::commands::{
        CertifyStableKeyP384Cmd as CertifyStableKeyCmd, SignStableKeyP384Cmd as SignStableKeyCmd,
    };
    use crate::{
        commands::{
            tests::TEST_LABEL, CertifyKeyFlags, Command, CommandHdr, DeriveContextCmd,
            DeriveContextFlags, SignFlags,
        },
        context::ContextHandle,
        dpe_instance::tests::{DPE_PROFILE, TEST_LOCALITIES},
        response::{CertifyKeyResp, Response},
        support::{test::SUPPORT, Support},
        tci::TciMeasurement,
        test_env, AlignedBuf, DpeFlags, State,
    };
    use caliptra_cfi_lib::CfiCounter;
    use core::mem::size_of;

    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    const TEST_SIGN_DIGEST: [u8; 64] = [7; 64];
    #[cfg(any(feature = "p256", feature = "p384"))]
    const TEST_SIGN_DIGEST: [u8; DPE_PROFILE.hash_size()] = TEST_DIGEST;

    fn stable_state() -> State {
        State::new(SUPPORT | Support::STABLE_IDENTITY, DpeFlags::empty())
    }

    fn certify_cmd(handle: ContextHandle, format: u32, override_count: u32) -> CertifyStableKeyCmd {
        CertifyStableKeyCmd {
            cmd: CertifyKeyCmd {
                handle,
                flags: CertifyKeyFlags::empty(),
                format,
                label: TEST_LABEL,
            },
            svn_overrides: SvnOverrides {
                count: override_count,
                ..Default::default()
            },
        }
    }

    fn sign_cmd(handle: ContextHandle, override_count: u32) -> SignStableKeyCmd {
        SignStableKeyCmd {
            cmd: SignCmd {
                handle,
                label: TEST_LABEL,
                flags: SignFlags::empty(),
                digest: TEST_SIGN_DIGEST,
            },
            svn_overrides: SvnOverrides {
                count: override_count,
                ..Default::default()
            },
        }
    }

    #[cfg(feature = "p384")]
    fn certify(cmd: &CertifyStableKeyCmd) -> CertifyStableKeyCommand<'_> {
        CertifyStableKeyCommand::P384(cmd)
    }
    #[cfg(all(feature = "p256", not(feature = "p384")))]
    fn certify(cmd: &CertifyStableKeyCmd) -> CertifyStableKeyCommand<'_> {
        CertifyStableKeyCommand::P256(cmd)
    }
    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    fn certify(cmd: &CertifyStableKeyCmd) -> CertifyStableKeyCommand<'_> {
        CertifyStableKeyCommand::Mldsa87(cmd)
    }

    #[cfg(feature = "p384")]
    fn sign(cmd: &SignStableKeyCmd) -> SignStableKeyCommand<'_> {
        SignStableKeyCommand::P384(cmd)
    }
    #[cfg(all(feature = "p256", not(feature = "p384")))]
    fn sign(cmd: &SignStableKeyCmd) -> SignStableKeyCommand<'_> {
        SignStableKeyCommand::P256(cmd)
    }
    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    fn sign(cmd: &SignStableKeyCmd) -> SignStableKeyCommand<'_> {
        SignStableKeyCommand::Mldsa87(cmd)
    }

    fn pubkey(resp: &CertifyKeyResp) -> Vec<u8> {
        match resp {
            #[cfg(feature = "p256")]
            CertifyKeyResp::P256(r) => [
                r.header.derived_pubkey_x.as_slice(),
                r.header.derived_pubkey_y.as_slice(),
            ]
            .concat(),
            #[cfg(feature = "p384")]
            CertifyKeyResp::P384(r) => [
                r.header.derived_pubkey_x.as_slice(),
                r.header.derived_pubkey_y.as_slice(),
            ]
            .concat(),
            #[cfg(feature = "ml-dsa")]
            CertifyKeyResp::Mldsa87(r) => r.header.pubkey.to_vec(),
        }
    }

    /// Derives a child of the default context with the given type, SVN and measurement.
    fn derive(
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        tci_type: u32,
        svn: u32,
        measurement: u8,
    ) {
        DeriveContextCmd {
            handle: ContextHandle::default(),
            data: TciMeasurement([measurement; DPE_PROFILE.hash_size()]),
            flags: DeriveContextFlags::MAKE_DEFAULT | DeriveContextFlags::INPUT_ALLOW_X509,
            tci_type,
            target_locality: 0,
            svn,
        }
        .execute(dpe, env, TEST_LOCALITIES[0])
        .unwrap();
    }

    fn certify_stable_pubkey(dpe: &mut DpeInstance, env: &mut dyn DpeEnv) -> Vec<u8> {
        let cmd = certify_cmd(ContextHandle::default(), CertifyKeyCommand::FORMAT_X509, 0);
        match certify(&cmd).execute(dpe, env, TEST_LOCALITIES[0]).unwrap() {
            Response::CertifyKey(resp) => pubkey(&resp),
            _ => panic!("Wrong response type."),
        }
    }

    #[test]
    fn test_deserialize() {
        CfiCounter::reset_for_test();
        let certify_cmd = certify_cmd(ContextHandle([1; 16]), CertifyKeyCommand::FORMAT_X509, 0);
        let mut buf =
            AlignedBuf::<{ size_of::<CommandHdr>() + size_of::<CertifyStableKeyCmd>() }>::new();
        let command = buf.as_mut_bytes();
        command[..size_of::<CommandHdr>()]
            .copy_from_slice(CommandHdr::new(DPE_PROFILE, Command::CERTIFY_STABLE_KEY).as_bytes());
        command[size_of::<CommandHdr>()..].copy_from_slice(certify_cmd.as_bytes());
        assert_eq!(
            Ok(Command::CertifyStableKey(certify(&certify_cmd))),
            Command::deserialize(DPE_PROFILE, command)
        );

        let sign_cmd = sign_cmd(ContextHandle([2; 16]), 0);
        let mut buf =
            AlignedBuf::<{ size_of::<CommandHdr>() + size_of::<SignStableKeyCmd>() }>::new();
        let command = buf.as_mut_bytes();
        command[..size_of::<CommandHdr>()]
            .copy_from_slice(CommandHdr::new(DPE_PROFILE, Command::SIGN_STABLE_KEY).as_bytes());
        command[size_of::<CommandHdr>()..].copy_from_slice(sign_cmd.as_bytes());
        assert_eq!(
            Ok(Command::SignStableKey(sign(&sign_cmd))),
            Command::deserialize(DPE_PROFILE, command)
        );

        // The SVN override list is part of the command.
        let hdr = CommandHdr::new(DPE_PROFILE, Command::SIGN_STABLE_KEY);
        let mut short = AlignedBuf::<{ size_of::<CommandHdr>() + size_of::<SignCmd>() }>::new();
        short.as_mut_bytes()[..size_of::<CommandHdr>()].copy_from_slice(hdr.as_bytes());
        assert_eq!(
            Err(DpeErrorCode::InvalidArgument),
            Command::deserialize(DPE_PROFILE, short.as_bytes())
        );
    }

    #[test]
    fn test_execute_serialized_command() {
        CfiCounter::reset_for_test();
        let mut state = stable_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let cmd = certify_cmd(ContextHandle::default(), CertifyKeyCommand::FORMAT_X509, 0);
        let mut buf =
            AlignedBuf::<{ size_of::<CommandHdr>() + size_of::<CertifyStableKeyCmd>() }>::new();
        let command = buf.as_mut_bytes();
        command[..size_of::<CommandHdr>()]
            .copy_from_slice(dpe.command_hdr(Command::CERTIFY_STABLE_KEY).as_bytes());
        command[size_of::<CommandHdr>()..].copy_from_slice(cmd.as_bytes());
        assert!(matches!(
            dpe.execute_serialized_command(&mut env, TEST_LOCALITIES[0], command)
                .unwrap(),
            Response::CertifyKey(_)
        ));

        let cmd = sign_cmd(ContextHandle::default(), 0);
        let mut buf =
            AlignedBuf::<{ size_of::<CommandHdr>() + size_of::<SignStableKeyCmd>() }>::new();
        let command = buf.as_mut_bytes();
        command[..size_of::<CommandHdr>()]
            .copy_from_slice(dpe.command_hdr(Command::SIGN_STABLE_KEY).as_bytes());
        command[size_of::<CommandHdr>()..].copy_from_slice(cmd.as_bytes());
        assert!(matches!(
            dpe.execute_serialized_command(&mut env, TEST_LOCALITIES[0], command)
                .unwrap(),
            Response::Sign(_)
        ));
    }

    #[test]
    fn test_not_supported_without_stable_identity() {
        CfiCounter::reset_for_test();
        let mut state = State::new(SUPPORT, DpeFlags::empty());
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let cmd = certify_cmd(ContextHandle::default(), CertifyKeyCommand::FORMAT_X509, 0);
        assert_eq!(
            Err(DpeErrorCode::ArgumentNotSupported),
            certify(&cmd).execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        );
        let cmd = sign_cmd(ContextHandle::default(), 0);
        assert_eq!(
            Err(DpeErrorCode::ArgumentNotSupported),
            sign(&cmd).execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        );
    }

    #[test]
    fn test_svn_overrides_rejected() {
        CfiCounter::reset_for_test();
        let mut state = stable_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        for (count, expected) in [
            (1, DpeErrorCode::ArgumentNotSupported),
            (MAX_SVN_OVERRIDES as u32, DpeErrorCode::ArgumentNotSupported),
            (MAX_SVN_OVERRIDES as u32 + 1, DpeErrorCode::InvalidArgument),
            (u32::MAX, DpeErrorCode::InvalidArgument),
        ] {
            let cmd = certify_cmd(
                ContextHandle::default(),
                CertifyKeyCommand::FORMAT_X509,
                count,
            );
            assert_eq!(
                Err(expected),
                certify(&cmd).execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            );
            let cmd = sign_cmd(ContextHandle::default(), count);
            assert_eq!(
                Err(expected),
                sign(&cmd).execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            );
        }
    }

    #[test]
    fn test_certify_requires_x509_format() {
        CfiCounter::reset_for_test();
        let mut state = State::new(
            SUPPORT | Support::STABLE_IDENTITY | Support::CSR,
            DpeFlags::empty(),
        );
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        for format in [CertifyKeyCommand::FORMAT_CSR, 2] {
            let cmd = certify_cmd(ContextHandle::default(), format, 0);
            assert_eq!(
                Err(DpeErrorCode::InvalidArgument),
                certify(&cmd).execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            );
        }
    }

    #[test]
    fn test_bad_handle_and_locality() {
        CfiCounter::reset_for_test();
        let mut state = stable_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let cmd = certify_cmd(ContextHandle([0xff; 16]), CertifyKeyCommand::FORMAT_X509, 0);
        assert_eq!(
            Err(DpeErrorCode::InvalidHandle),
            certify(&cmd).execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        );
        let cmd = sign_cmd(ContextHandle([0xff; 16]), 0);
        assert_eq!(
            Err(DpeErrorCode::InvalidHandle),
            sign(&cmd).execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        );

        let cmd = sign_cmd(ContextHandle::default(), 0);
        assert_eq!(
            Err(DpeErrorCode::InvalidLocality),
            sign(&cmd).execute(&mut dpe, &mut env, TEST_LOCALITIES[1])
        );
    }

    #[test]
    fn test_stable_key_ignores_measurements() {
        let stable_key = |measurement: u8, svn: u32, tci_type: u32| {
            CfiCounter::reset_for_test();
            let mut state = stable_state();
            test_env!(env, &mut state);
            let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();
            derive(&mut dpe, &mut env, tci_type, svn, measurement);
            certify_stable_pubkey(&mut dpe, &mut env)
        };

        let key = stable_key(1, 5, 7);
        // Deterministic.
        assert_eq!(key, stable_key(1, 5, 7));
        // The measurement is not an input.
        assert_eq!(key, stable_key(2, 5, 7));
        // The SVN and type of each node are inputs.
        assert_ne!(key, stable_key(1, 6, 7));
        assert_ne!(key, stable_key(1, 5, 8));
    }

    #[test]
    fn test_stable_key_differs_from_certify_key() {
        CfiCounter::reset_for_test();
        let mut state = stable_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();
        derive(&mut dpe, &mut env, 7, 5, 1);

        let certify_key_cmd = CertifyKeyCmd {
            handle: ContextHandle::default(),
            flags: CertifyKeyFlags::empty(),
            format: CertifyKeyCommand::FORMAT_X509,
            label: TEST_LABEL,
        };
        let certify_key_pubkey = match CertifyKeyCommand::from(&certify_key_cmd)
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap()
        {
            Response::CertifyKey(resp) => pubkey(&resp),
            _ => panic!("Wrong response type."),
        };
        assert_ne!(
            certify_key_pubkey,
            certify_stable_pubkey(&mut dpe, &mut env)
        );
    }

    #[test]
    fn test_stable_key_depends_on_every_node() {
        CfiCounter::reset_for_test();
        let mut state = stable_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();
        derive(&mut dpe, &mut env, 1, 3, 1);
        let parent_key = certify_stable_pubkey(&mut dpe, &mut env);
        derive(&mut dpe, &mut env, 2, 4, 1);
        assert_ne!(parent_key, certify_stable_pubkey(&mut dpe, &mut env));
    }

    #[test]
    fn test_svn_only_extension_only_in_stable_certificates() {
        // PLACEHOLDER OID 1.3.6.1.4.1.42623.1.4
        const SVN_ONLY_OID: [u8; 10] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xCC, 0x7F, 0x01, 0x04];
        let has_extension =
            |cert: &[u8]| cert.windows(SVN_ONLY_OID.len()).any(|w| w == SVN_ONLY_OID);

        CfiCounter::reset_for_test();
        let mut state = stable_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let cmd = certify_cmd(ContextHandle::default(), CertifyKeyCommand::FORMAT_X509, 0);
        let Response::CertifyKey(resp) = certify(&cmd)
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap()
        else {
            panic!("Wrong response type.");
        };
        assert!(has_extension(resp.cert().unwrap()));

        let certify_key_cmd = CertifyKeyCmd {
            handle: ContextHandle::default(),
            flags: CertifyKeyFlags::empty(),
            format: CertifyKeyCommand::FORMAT_X509,
            label: TEST_LABEL,
        };
        let Response::CertifyKey(resp) = CertifyKeyCommand::from(&certify_key_cmd)
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap()
        else {
            panic!("Wrong response type.");
        };
        assert!(!has_extension(resp.cert().unwrap()));
    }

    #[test]
    fn test_default_handle_is_retained() {
        CfiCounter::reset_for_test();
        let mut state = stable_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let cmd = certify_cmd(ContextHandle::default(), CertifyKeyCommand::FORMAT_X509, 0);
        match certify(&cmd)
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap()
        {
            Response::CertifyKey(resp) => assert_eq!(
                resp.resp_hdr().status,
                DpeErrorCode::NoError.get_error_code()
            ),
            _ => panic!("Wrong response type."),
        }
        let cmd = sign_cmd(ContextHandle::default(), 0);
        match sign(&cmd)
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap()
        {
            Response::Sign(resp) => assert_eq!(
                resp.resp_hdr().status,
                DpeErrorCode::NoError.get_error_code()
            ),
            _ => panic!("Wrong response type."),
        }
        assert!(env
            .state
            .get_active_context_pos(&ContextHandle::default(), TEST_LOCALITIES[0])
            .is_ok());
    }

    #[cfg(any(feature = "p256", feature = "p384"))]
    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_sign_verifies_with_certified_key() {
        use crate::response::SignResp;
        use openssl::{bn::BigNum, ecdsa::EcdsaSig, x509::X509};

        CfiCounter::reset_for_test();
        let mut state = stable_state();
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();
        derive(&mut dpe, &mut env, 7, 5, 1);

        let sign_cmd = sign_cmd(ContextHandle::default(), 0);
        let (r, s) = match sign(&sign_cmd)
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap()
        {
            #[cfg(feature = "p384")]
            Response::Sign(SignResp::P384(resp)) => (resp.sig_r.to_vec(), resp.sig_s.to_vec()),
            #[cfg(feature = "p256")]
            Response::Sign(SignResp::P256(resp)) => (resp.sig_r.to_vec(), resp.sig_s.to_vec()),
            _ => panic!("Wrong response type."),
        };

        let certify_cmd = certify_cmd(ContextHandle::default(), CertifyKeyCommand::FORMAT_X509, 0);
        let resp = match certify(&certify_cmd)
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
            .unwrap()
        {
            Response::CertifyKey(resp) => resp,
            _ => panic!("Wrong response type."),
        };
        let pub_key = X509::from_der(resp.cert().unwrap())
            .unwrap()
            .public_key()
            .unwrap()
            .ec_key()
            .unwrap();

        let sig = EcdsaSig::from_private_components(
            BigNum::from_slice(&r).unwrap(),
            BigNum::from_slice(&s).unwrap(),
        )
        .unwrap();
        assert!(sig.verify(&TEST_SIGN_DIGEST, &pub_key).unwrap());
    }
}
