/*++
Licensed under the Apache-2.0 license.

Abstract:
    DPE Commands and deserialization.
--*/
pub use self::certify_key::{
    CertifyKeyCommand, CertifyKeyFlags, CertifyKeyP256Cmd, CertifyKeyP384Cmd,
};
pub use self::derive_context::{DeriveContextCmd, DeriveContextFlags};
pub use self::destroy_context::DestroyCtxCmd;
pub use self::get_certificate_chain::GetCertificateChainCmd;
pub use self::get_profile::GetProfileCmd;
pub use self::initialize_context::InitCtxCmd;
pub use self::sign::{SignCommand, SignFlags, SignP256Cmd, SignP384Cmd};
#[cfg(not(feature = "disable_stable_identity"))]
pub use self::stable_key::{
    CertifyStableKeyCommand, CertifyStableKeyP256Cmd, CertifyStableKeyP384Cmd,
    SignStableKeyCommand, SignStableKeyP256Cmd, SignStableKeyP384Cmd, SvnOverride, SvnOverrides,
    MAX_SVN_OVERRIDES,
};
pub use self::update_context_measurement::UpdateContextMeasurementCmd;
#[cfg(feature = "cfi")]
use caliptra_cfi_derive::{cfi_impl_fn, Launder};
use caliptra_dpe_response_buffer::{ResponseBuffer, SliceResponseBuffer};

#[cfg(not(feature = "disable_stable_identity"))]
#[cfg(feature = "ml-dsa")]
pub use self::stable_key::{
    CertifyStableKeyMldsa87Cmd, SignStableKeyMldsa87Cmd, SignStableKeyMldsa87RawCmd,
};
#[cfg(feature = "ml-dsa")]
pub use {self::certify_key::CertifyKeyMldsa87Cmd, sign::SignMldsa87Cmd, sign::SignMldsa87RawCmd};

#[cfg(not(feature = "disable_rotate_context"))]
pub use self::rotate_context::{RotateCtxCmd, RotateCtxFlags};

#[cfg(feature = "ml-dsa")]
use crate::response::{CertifyKeyMldsa87Resp, SignMlDsaResp};
#[cfg(feature = "p256")]
use crate::response::{CertifyKeyP256Resp, SignP256Resp};
#[cfg(feature = "p384")]
use crate::response::{CertifyKeyP384Resp, SignP384Resp};
use crate::{
    dpe_instance::{DpeEnv, DpeInstance},
    error::{DpeErrorCode, InternalErrorCode},
    response::{
        CertifyKeyResp, DeriveContextExportedCdiResp, DeriveContextResp, GetCertificateChainResp,
        GetProfileResp, NewHandleResp, Response, ResponseHdr, SignResp,
        UpdateContextMeasurementResp,
    },
    DpeProfile,
};
use core::mem::size_of;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes};

mod certify_key;
mod derive_context;
mod destroy_context;
mod get_certificate_chain;
mod get_profile;
mod initialize_context;
#[cfg(not(feature = "disable_rotate_context"))]
mod rotate_context;
mod sign;
#[cfg(not(feature = "disable_stable_identity"))]
mod stable_key;
mod update_context_measurement;

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "cfi", derive(Launder))]
#[repr(C)]
pub enum Command<'a> {
    GetProfile(&'a GetProfileCmd),
    InitCtx(&'a InitCtxCmd),
    DeriveContext(&'a DeriveContextCmd),
    CertifyKey(CertifyKeyCommand<'a>),
    Sign(SignCommand<'a>),
    #[cfg(not(feature = "disable_rotate_context"))]
    RotateCtx(&'a RotateCtxCmd),
    DestroyCtx(&'a DestroyCtxCmd),
    GetCertificateChain(&'a GetCertificateChainCmd),
    /// Vendor command 0x80000000: update a child context's TCI authorized by the parent.
    UpdateContextMeasurement(&'a UpdateContextMeasurementCmd),
    /// Vendor command 0x80000001: CertifyKey with a CDI derived by `stable-cdi-derivation`.
    #[cfg(not(feature = "disable_stable_identity"))]
    CertifyStableKey(CertifyStableKeyCommand<'a>),
    /// Vendor command 0x80000002: Sign with a CDI derived by `stable-cdi-derivation`.
    #[cfg(not(feature = "disable_stable_identity"))]
    SignStableKey(SignStableKeyCommand<'a>),
}

impl Command<'_> {
    pub const GET_PROFILE: u32 = 0x01;
    pub const INITIALIZE_CONTEXT: u32 = 0x07;
    pub const DERIVE_CONTEXT: u32 = 0x08;
    pub const CERTIFY_KEY: u32 = 0x09;
    pub const SIGN: u32 = 0x0A;
    #[cfg(not(feature = "disable_rotate_context"))]
    pub const ROTATE_CONTEXT_HANDLE: u32 = 0x0e;
    pub const DESTROY_CONTEXT: u32 = 0x0f;
    pub const GET_CERTIFICATE_CHAIN: u32 = 0x10;
    /// Vendor command: UpdateContextMeasurement (first vendor slot per the iROT profile spec).
    pub const UPDATE_CONTEXT_MEASUREMENT: u32 = 0x80000000;
    #[cfg(not(feature = "disable_stable_identity"))]
    pub const CERTIFY_STABLE_KEY: u32 = 0x80000001;
    #[cfg(not(feature = "disable_stable_identity"))]
    pub const SIGN_STABLE_KEY: u32 = 0x80000002;

    /// Returns the command with its parameters given a slice of bytes.
    ///
    /// # Arguments
    ///
    /// * `bytes` - serialized command
    pub fn deserialize(profile: DpeProfile, bytes: &'_ [u8]) -> Result<Command<'_>, DpeErrorCode> {
        let header = CommandHdr::try_from_with_profile(profile, bytes)?;
        let bytes = bytes
            .get(size_of::<CommandHdr>()..)
            .ok_or(DpeErrorCode::InvalidCommand)?;

        match header.cmd_id {
            Command::GET_PROFILE => Self::parse_command(Command::GetProfile, bytes),
            Command::INITIALIZE_CONTEXT => Self::parse_command(Command::InitCtx, bytes),
            Command::DERIVE_CONTEXT => Self::parse_command(Command::DeriveContext, bytes),
            Command::CERTIFY_KEY => Ok(CertifyKeyCommand::deserialize(profile, bytes)?.into()),
            Command::SIGN => Ok(Command::Sign(SignCommand::deserialize(profile, bytes)?)),
            #[cfg(not(feature = "disable_rotate_context"))]
            Command::ROTATE_CONTEXT_HANDLE => Self::parse_command(Command::RotateCtx, bytes),
            Command::DESTROY_CONTEXT => Self::parse_command(Command::DestroyCtx, bytes),
            Command::GET_CERTIFICATE_CHAIN => {
                Self::parse_command(Command::GetCertificateChain, bytes)
            }
            Command::UPDATE_CONTEXT_MEASUREMENT => {
                Self::parse_command(Command::UpdateContextMeasurement, bytes)
            }
            #[cfg(not(feature = "disable_stable_identity"))]
            Command::CERTIFY_STABLE_KEY => Ok(Command::CertifyStableKey(
                CertifyStableKeyCommand::deserialize(profile, bytes)?,
            )),
            #[cfg(not(feature = "disable_stable_identity"))]
            Command::SIGN_STABLE_KEY => Ok(Command::SignStableKey(
                SignStableKeyCommand::deserialize(profile, bytes)?,
            )),
            _ => Err(DpeErrorCode::InvalidCommand),
        }
    }

    fn parse_command<'a, T: FromBytes + KnownLayout + Immutable + 'a>(
        build: impl FnOnce(&'a T) -> Command<'a>,
        bytes: &'a [u8],
    ) -> Result<Command<'a>, DpeErrorCode> {
        let (prefix, _remaining_bytes) =
            T::ref_from_prefix(bytes).map_err(|_| DpeErrorCode::InvalidArgument)?;
        Ok(build(prefix))
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Command::CertifyKey(cmd) => cmd.as_bytes(),
            Command::DeriveContext(cmd) => cmd.as_bytes(),
            Command::GetCertificateChain(cmd) => cmd.as_bytes(),
            Command::DestroyCtx(cmd) => cmd.as_bytes(),
            Command::GetProfile(cmd) => cmd.as_bytes(),
            Command::InitCtx(cmd) => cmd.as_bytes(),
            #[cfg(not(feature = "disable_rotate_context"))]
            Command::RotateCtx(cmd) => cmd.as_bytes(),
            Command::Sign(cmd) => cmd.as_bytes(),
            Command::UpdateContextMeasurement(cmd) => cmd.as_bytes(),
            #[cfg(not(feature = "disable_stable_identity"))]
            Command::CertifyStableKey(cmd) => cmd.as_bytes(),
            #[cfg(not(feature = "disable_stable_identity"))]
            Command::SignStableKey(cmd) => cmd.as_bytes(),
        }
    }

    pub fn id(&self) -> u32 {
        match self {
            Command::GetProfile(_) => Command::GET_PROFILE,
            Command::InitCtx(_) => Command::INITIALIZE_CONTEXT,
            Command::DeriveContext(_) => Command::DERIVE_CONTEXT,
            Command::CertifyKey(_) => Command::CERTIFY_KEY,
            Command::Sign(_) => Command::SIGN,
            #[cfg(not(feature = "disable_rotate_context"))]
            Command::RotateCtx(_) => Command::ROTATE_CONTEXT_HANDLE,
            Command::DestroyCtx(_) => Command::DESTROY_CONTEXT,
            Command::GetCertificateChain(_) => Command::GET_CERTIFICATE_CHAIN,
            Command::UpdateContextMeasurement(_) => Command::UPDATE_CONTEXT_MEASUREMENT,
            #[cfg(not(feature = "disable_stable_identity"))]
            Command::CertifyStableKey(_) => Command::CERTIFY_STABLE_KEY,
            #[cfg(not(feature = "disable_stable_identity"))]
            Command::SignStableKey(_) => Command::SIGN_STABLE_KEY,
        }
    }
}

impl From<&Command<'_>> for u32 {
    fn from(cmd: &Command) -> u32 {
        cmd.id()
    }
}

impl From<&mut Command<'_>> for u32 {
    fn from(cmd: &mut Command) -> u32 {
        cmd.id()
    }
}

impl From<Command<'_>> for u32 {
    fn from(cmd: Command) -> u32 {
        cmd.id()
    }
}

impl<'a> From<&'a InitCtxCmd> for Command<'a> {
    fn from(cmd: &'a InitCtxCmd) -> Command<'a> {
        Command::InitCtx(cmd)
    }
}

impl<'a> From<&'a DeriveContextCmd> for Command<'a> {
    fn from(cmd: &'a DeriveContextCmd) -> Command<'a> {
        Command::DeriveContext(cmd)
    }
}

impl<'a> From<CertifyKeyCommand<'a>> for Command<'a> {
    fn from(cmd: CertifyKeyCommand<'a>) -> Command<'a> {
        Command::CertifyKey(cmd)
    }
}

#[cfg(feature = "p256")]
impl<'a> From<&'a CertifyKeyP256Cmd> for Command<'a> {
    fn from(cmd: &'a CertifyKeyP256Cmd) -> Command<'a> {
        Command::CertifyKey(CertifyKeyCommand::P256(cmd))
    }
}

#[cfg(feature = "p384")]
impl<'a> From<&'a CertifyKeyP384Cmd> for Command<'a> {
    fn from(cmd: &'a CertifyKeyP384Cmd) -> Command<'a> {
        Command::CertifyKey(CertifyKeyCommand::P384(cmd))
    }
}

#[cfg(feature = "ml-dsa")]
impl<'a> From<&'a CertifyKeyMldsa87Cmd> for Command<'a> {
    fn from(cmd: &'a CertifyKeyMldsa87Cmd) -> Command<'a> {
        Command::CertifyKey(CertifyKeyCommand::Mldsa87(cmd))
    }
}

impl<'a> From<SignCommand<'a>> for Command<'a> {
    fn from(cmd: SignCommand<'a>) -> Command<'a> {
        Command::Sign(cmd)
    }
}

#[cfg(feature = "p256")]
impl<'a> From<&'a SignP256Cmd> for Command<'a> {
    fn from(cmd: &'a SignP256Cmd) -> Command<'a> {
        Command::Sign(SignCommand::P256(cmd))
    }
}

#[cfg(feature = "p384")]
impl<'a> From<&'a SignP384Cmd> for Command<'a> {
    fn from(cmd: &'a SignP384Cmd) -> Command<'a> {
        Command::Sign(SignCommand::P384(cmd))
    }
}

#[cfg(feature = "ml-dsa")]
impl<'a> From<&'a SignMldsa87Cmd> for Command<'a> {
    fn from(cmd: &'a SignMldsa87Cmd) -> Command<'a> {
        Command::Sign(SignCommand::Mldsa87(cmd))
    }
}

#[cfg(feature = "ml-dsa")]
impl<'a> From<&'a SignMldsa87RawCmd> for Command<'a> {
    fn from(cmd: &'a SignMldsa87RawCmd) -> Command<'a> {
        Command::Sign(SignCommand::Mldsa87Raw(cmd))
    }
}

#[cfg(not(feature = "disable_rotate_context"))]
impl<'a> From<&'a RotateCtxCmd> for Command<'a> {
    fn from(cmd: &'a RotateCtxCmd) -> Command<'a> {
        Command::RotateCtx(cmd)
    }
}

impl<'a> From<&'a DestroyCtxCmd> for Command<'a> {
    fn from(cmd: &'a DestroyCtxCmd) -> Command<'a> {
        Command::DestroyCtx(cmd)
    }
}

impl<'a> From<&'a GetCertificateChainCmd> for Command<'a> {
    fn from(cmd: &'a GetCertificateChainCmd) -> Command<'a> {
        Command::GetCertificateChain(cmd)
    }
}

impl<'a> From<&'a UpdateContextMeasurementCmd> for Command<'a> {
    fn from(cmd: &'a UpdateContextMeasurementCmd) -> Command<'a> {
        Command::UpdateContextMeasurement(cmd)
    }
}

#[cfg(not(feature = "disable_stable_identity"))]
impl<'a> From<&'a CertifyStableKeyCommand<'a>> for Command<'a> {
    fn from(cmd: &'a CertifyStableKeyCommand<'a>) -> Command<'a> {
        Command::CertifyStableKey(*cmd)
    }
}

#[cfg(not(feature = "disable_stable_identity"))]
impl<'a> From<&'a SignStableKeyCommand<'a>> for Command<'a> {
    fn from(cmd: &'a SignStableKeyCommand<'a>) -> Command<'a> {
        Command::SignStableKey(*cmd)
    }
}

impl<'a> From<&'a CertifyKeyCommand<'a>> for Command<'a> {
    fn from(cmd: &'a CertifyKeyCommand<'a>) -> Command<'a> {
        match cmd {
            #[cfg(feature = "p256")]
            CertifyKeyCommand::P256(cmd) => Command::CertifyKey(CertifyKeyCommand::P256(cmd)),
            #[cfg(feature = "p384")]
            CertifyKeyCommand::P384(cmd) => Command::CertifyKey(CertifyKeyCommand::P384(cmd)),
            #[cfg(feature = "ml-dsa")]
            CertifyKeyCommand::Mldsa87(cmd) => Command::CertifyKey(CertifyKeyCommand::Mldsa87(cmd)),
        }
    }
}

impl<'a> From<&'a GetProfileCmd> for Command<'a> {
    fn from(cmd: &'a GetProfileCmd) -> Command<'a> {
        Command::GetProfile(cmd)
    }
}

impl<'a> From<&'a SignCommand<'a>> for Command<'a> {
    fn from(cmd: &'a SignCommand<'a>) -> Command<'a> {
        match cmd {
            #[cfg(feature = "p256")]
            SignCommand::P256(cmd) => Command::Sign(SignCommand::P256(cmd)),
            #[cfg(feature = "p384")]
            SignCommand::P384(cmd) => Command::Sign(SignCommand::P384(cmd)),
            #[cfg(feature = "ml-dsa")]
            SignCommand::Mldsa87(cmd) => Command::Sign(SignCommand::Mldsa87(cmd)),
            #[cfg(feature = "ml-dsa")]
            SignCommand::Mldsa87Raw(cmd) => Command::Sign(SignCommand::Mldsa87Raw(cmd)),
        }
    }
}

impl CommandExecution for Command<'_> {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        match self {
            Command::CertifyKey(cmd) => cmd.execute_serialized(dpe, env, locality, out),
            Command::DeriveContext(cmd) => cmd.execute_serialized(dpe, env, locality, out),
            Command::GetCertificateChain(cmd) => cmd.execute_serialized(dpe, env, locality, out),
            Command::DestroyCtx(cmd) => cmd.execute_serialized(dpe, env, locality, out),
            Command::GetProfile(cmd) => cmd.execute_serialized(dpe, env, locality, out),
            Command::InitCtx(cmd) => cmd.execute_serialized(dpe, env, locality, out),
            #[cfg(not(feature = "disable_rotate_context"))]
            Command::RotateCtx(cmd) => cmd.execute_serialized(dpe, env, locality, out),
            Command::Sign(cmd) => cmd.execute_serialized(dpe, env, locality, out),
            Command::UpdateContextMeasurement(cmd) => {
                cmd.execute_serialized(dpe, env, locality, out)
            }
            #[cfg(not(feature = "disable_stable_identity"))]
            Command::CertifyStableKey(cmd) => cmd.execute_serialized(dpe, env, locality, out),
            #[cfg(not(feature = "disable_stable_identity"))]
            Command::SignStableKey(cmd) => cmd.execute_serialized(dpe, env, locality, out),
        }
    }
}

pub trait CommandExecution {
    fn execute<'a>(
        &'a self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
    ) -> Result<Response, DpeErrorCode>
    where
        Command<'a>: From<&'a Self>,
    {
        // This macro creates an on-stack buffer whose size is determined by the specific response
        // type rather than the generic `Response`, in order to reduce stack usage caused by
        // calling `try_read_from_bytes` on a generic `Response`.
        // miri alignment: use u32 buffer to ensure 4-byte alignment for zerocopy
        macro_rules! exec {
            ($resp_type:ty, $f:expr) => {{
                let mut buf = [0u32; size_of::<$resp_type>().div_ceil(4)];
                let mut resp_buf = SliceResponseBuffer::new(buf.as_mut_bytes());
                self.execute_serialized(dpe, env, locality, &mut resp_buf)?;
                <$resp_type>::try_read_from_bytes(buf.as_bytes())
                    .map($f)
                    .map_err(|_| {
                        DpeErrorCode::from(InternalErrorCode::ResponseDeserializationFailed)
                    })
            }};
        }

        match Command::from(self) {
            Command::GetProfile(_) => exec!(GetProfileResp, Response::GetProfile),
            Command::InitCtx(_) => exec!(NewHandleResp, Response::InitCtx),
            Command::DeriveContext(cmd) if cmd.flags.exports_cdi() => exec!(
                DeriveContextExportedCdiResp,
                Response::DeriveContextExportedCdi
            ),
            Command::DeriveContext(_) => exec!(DeriveContextResp, Response::DeriveContext),
            #[cfg(feature = "p384")]
            Command::CertifyKey(CertifyKeyCommand::P384(_)) => {
                exec!(CertifyKeyP384Resp, |r| Response::CertifyKey(
                    CertifyKeyResp::P384(r)
                ))
            }
            #[cfg(all(feature = "p384", not(feature = "disable_stable_identity")))]
            Command::CertifyStableKey(CertifyStableKeyCommand::P384(_)) => {
                exec!(CertifyKeyP384Resp, |r| Response::CertifyKey(
                    CertifyKeyResp::P384(r)
                ))
            }
            #[cfg(feature = "p256")]
            Command::CertifyKey(CertifyKeyCommand::P256(_)) => {
                exec!(CertifyKeyP256Resp, |r| Response::CertifyKey(
                    CertifyKeyResp::P256(r)
                ))
            }
            #[cfg(all(feature = "p256", not(feature = "disable_stable_identity")))]
            Command::CertifyStableKey(CertifyStableKeyCommand::P256(_)) => {
                exec!(CertifyKeyP256Resp, |r| Response::CertifyKey(
                    CertifyKeyResp::P256(r)
                ))
            }
            #[cfg(feature = "ml-dsa")]
            Command::CertifyKey(CertifyKeyCommand::Mldsa87(_)) => {
                exec!(CertifyKeyMldsa87Resp, |r| Response::CertifyKey(
                    CertifyKeyResp::Mldsa87(r)
                ))
            }
            #[cfg(all(feature = "ml-dsa", not(feature = "disable_stable_identity")))]
            Command::CertifyStableKey(CertifyStableKeyCommand::Mldsa87(_)) => {
                exec!(CertifyKeyMldsa87Resp, |r| Response::CertifyKey(
                    CertifyKeyResp::Mldsa87(r)
                ))
            }
            #[cfg(feature = "p384")]
            Command::Sign(SignCommand::P384(_)) => {
                exec!(SignP384Resp, |r| Response::Sign(SignResp::P384(r)))
            }
            #[cfg(all(feature = "p384", not(feature = "disable_stable_identity")))]
            Command::SignStableKey(SignStableKeyCommand::P384(_)) => {
                exec!(SignP384Resp, |r| Response::Sign(SignResp::P384(r)))
            }
            #[cfg(feature = "p256")]
            Command::Sign(SignCommand::P256(_)) => {
                exec!(SignP256Resp, |r| Response::Sign(SignResp::P256(r)))
            }
            #[cfg(all(feature = "p256", not(feature = "disable_stable_identity")))]
            Command::SignStableKey(SignStableKeyCommand::P256(_)) => {
                exec!(SignP256Resp, |r| Response::Sign(SignResp::P256(r)))
            }
            #[cfg(feature = "ml-dsa")]
            Command::Sign(SignCommand::Mldsa87(_) | SignCommand::Mldsa87Raw(_)) => {
                exec!(SignMlDsaResp, |r| Response::Sign(SignResp::Mldsa87(r)))
            }
            #[cfg(all(feature = "ml-dsa", not(feature = "disable_stable_identity")))]
            Command::SignStableKey(
                SignStableKeyCommand::Mldsa87(_) | SignStableKeyCommand::Mldsa87Raw(_),
            ) => {
                exec!(SignMlDsaResp, |r| Response::Sign(SignResp::Mldsa87(r)))
            }
            Command::DestroyCtx(_) => exec!(ResponseHdr, Response::DestroyCtx),
            Command::GetCertificateChain(_) => {
                exec!(GetCertificateChainResp, Response::GetCertificateChain)
            }
            #[cfg(not(feature = "disable_rotate_context"))]
            Command::RotateCtx(_) => exec!(NewHandleResp, Response::RotateCtx),
            Command::UpdateContextMeasurement(_) => exec!(
                UpdateContextMeasurementResp,
                Response::UpdateContextMeasurement
            ),
        }
    }

    /// CFI wrapper around execute
    ///
    /// To implement this function, you need to add the
    /// cfi_impl_fn proc_macro to execute.
    #[cfg(feature = "cfi")]
    fn __cfi_execute<'a>(
        &'a self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
    ) -> Result<Response, DpeErrorCode>
    where
        Command<'a>: From<&'a Self>,
    {
        self.execute(dpe, env, locality)
    }

    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode>;

    /// CFI wrapper around execute
    ///
    /// To implement this function, you need to add the
    /// cfi_impl_fn proc_macro to execute.
    #[cfg(feature = "cfi")]
    fn __cfi_execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode>;
}

// ABI Command structures

#[repr(C)]
#[derive(
    Debug,
    PartialEq,
    Eq,
    zerocopy::FromBytes,
    zerocopy::IntoBytes,
    zerocopy::Immutable,
    zerocopy::KnownLayout,
)]
// miri: enforce zerocopy 4-byte alignment
#[repr(align(4))]
pub struct CommandHdr {
    pub magic: u32,
    pub cmd_id: u32,
    pub profile: u32,
}

impl CommandHdr {
    const DPE_COMMAND_MAGIC: u32 = u32::from_be_bytes(*b"DPEC");

    pub fn new(profile: DpeProfile, cmd_id: u32) -> CommandHdr {
        CommandHdr {
            magic: Self::DPE_COMMAND_MAGIC,
            cmd_id,
            profile: profile as u32,
        }
    }

    fn try_from_with_profile(profile: DpeProfile, raw: &[u8]) -> Result<Self, DpeErrorCode> {
        let header = CommandHdr::try_from(raw)?;
        // The client doesn't know what profile is implemented when calling the `GetProfile`
        // command. But, all other commands should be directed towards the correct profile.
        if header.cmd_id != Command::GET_PROFILE && header.profile != profile as u32 {
            return Err(DpeErrorCode::InvalidCommand);
        }
        Ok(header)
    }
}

impl TryFrom<&[u8]> for CommandHdr {
    type Error = DpeErrorCode;

    fn try_from(raw: &[u8]) -> Result<Self, Self::Error> {
        let (header, _remaining_bytes) =
            CommandHdr::read_from_prefix(raw).map_err(|_| DpeErrorCode::InvalidCommand)?;
        if header.magic != Self::DPE_COMMAND_MAGIC {
            return Err(DpeErrorCode::InvalidCommand);
        }
        Ok(header)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
pub mod tests {
    use super::*;
    use crate::dpe_instance::tests::DPE_PROFILE;
    use crate::DpeProfile;
    use caliptra_cfi_lib::CfiCounter;
    use caliptra_dpe_platform::default::{DefaultPlatform, DefaultPlatformProfile};
    use zerocopy::IntoBytes;

    #[cfg(all(feature = "p256", not(feature = "p384"), not(feature = "ml-dsa")))]
    pub const TEST_DIGEST: [u8; DPE_PROFILE.hash_size()] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32,
    ];
    #[cfg(any(feature = "p384", feature = "ml-dsa"))]
    pub const TEST_DIGEST: [u8; DPE_PROFILE.hash_size()] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
    ];

    #[cfg(all(feature = "p256", not(feature = "p384"), not(feature = "ml-dsa")))]
    pub const TEST_LABEL: [u8; DPE_PROFILE.hash_size()] = [
        32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10,
        9, 8, 7, 6, 5, 4, 3, 2, 1,
    ];
    #[cfg(any(feature = "p384", feature = "ml-dsa"))]
    pub const TEST_LABEL: [u8; DPE_PROFILE.hash_size()] = [
        48, 47, 46, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 32, 31, 30, 29, 28, 27, 26,
        25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1,
    ];

    #[cfg(feature = "p384")]
    pub const DEFAULT_PLATFORM: DefaultPlatform = DefaultPlatform(DefaultPlatformProfile::P384);
    #[cfg(all(feature = "p256", not(feature = "p384")))]
    pub const DEFAULT_PLATFORM: DefaultPlatform = DefaultPlatform(DefaultPlatformProfile::P256);
    #[cfg(all(feature = "ml-dsa", not(feature = "p384"), not(feature = "p256")))]
    pub const DEFAULT_PLATFORM: DefaultPlatform = DefaultPlatform(DefaultPlatformProfile::Mldsa87);

    pub const PROFILES: [DpeProfile; 1] = [DPE_PROFILE];

    const TEST_GET_PROFILE_CMD: GetProfileCmd = GetProfileCmd;

    const DEFAULT_COMMAND_HDR: CommandHdr = CommandHdr {
        magic: CommandHdr::DPE_COMMAND_MAGIC,
        cmd_id: Command::GET_PROFILE,
        profile: DPE_PROFILE as u32,
    };

    #[test]
    fn test_deserialize_get_profile() {
        CfiCounter::reset_for_test();
        assert_eq!(
            Ok(Command::GetProfile(&TEST_GET_PROFILE_CMD)),
            Command::deserialize(
                DPE_PROFILE,
                CommandHdr::new(DPE_PROFILE, Command::GET_PROFILE).as_bytes()
            )
        );
    }

    #[test]
    fn test_slice_to_command_hdr() {
        CfiCounter::reset_for_test();
        let invalid_command: Result<CommandHdr, DpeErrorCode> = Err(DpeErrorCode::InvalidCommand);

        // Test if too small.
        assert_eq!(
            invalid_command,
            CommandHdr::try_from([0u8; size_of::<CommandHdr>() - 1].as_slice()),
        );

        // Test wrong magic.
        assert_eq!(
            invalid_command,
            CommandHdr::try_from(
                CommandHdr {
                    magic: 0,
                    ..DEFAULT_COMMAND_HDR
                }
                .as_bytes()
            )
        );

        // Test wrong profile. Use 0 which is never a valid DpeProfile discriminant.
        let profile = DPE_PROFILE;
        let wrong_profile: u32 = 0;

        // All commands should check the profile except GetProfile.
        assert_eq!(
            Err(DpeErrorCode::InvalidCommand),
            Command::deserialize(
                profile,
                CommandHdr {
                    profile: wrong_profile,
                    cmd_id: Command::INITIALIZE_CONTEXT,
                    ..DEFAULT_COMMAND_HDR
                }
                .as_bytes()
            )
        );

        // Make sure GetProfile doesn't care.
        assert!(Command::deserialize(
            profile,
            CommandHdr {
                profile: wrong_profile,
                ..DEFAULT_COMMAND_HDR
            }
            .as_bytes()
        )
        .is_ok());

        // Test correct command. Using random command ID to check endianness and consistency.
        const GOOD_HEADER: CommandHdr = CommandHdr {
            cmd_id: 0x8765_4321,
            ..DEFAULT_COMMAND_HDR
        };
        assert_eq!(
            GOOD_HEADER,
            CommandHdr::try_from(GOOD_HEADER.as_bytes()).unwrap()
        );
    }
}
