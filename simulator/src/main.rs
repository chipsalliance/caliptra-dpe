// Licensed under the Apache-2.0 license

#[cfg(not(feature = "rustcrypto"))]
compile_error!("must provide a crypto implementation");

use caliptra_dpe::dpe_instance::DpeEnvImpl;
use caliptra_dpe::DpeFlags;
use caliptra_dpe::{dpe_instance::DpeEnv, response::Response, support::Support, DpeInstance};
use caliptra_dpe_platform::default::{DefaultPlatform, DefaultPlatformProfile};
use clap::Parser;
use log::{error, info, trace, warn};
use profile::*;
use std::fs;
use std::io::{Error, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process;

#[cfg(all(feature = "p256", not(feature = "p384"), not(feature = "ml-dsa")))]
mod profile {
    use super::*;
    pub const DPE_PROFILE: caliptra_dpe::DpeProfile = caliptra_dpe::DpeProfile::P256Sha256;
    pub const PLATFORM_PROFILE: DefaultPlatformProfile = DefaultPlatformProfile::P256;
    pub fn new_crypto() -> caliptra_dpe_crypto::RustCryptoImpl {
        caliptra_dpe_crypto::RustCryptoImpl::new_ecc256()
    }
}

#[cfg(feature = "p384")]
mod profile {
    use super::*;
    pub const DPE_PROFILE: caliptra_dpe::DpeProfile = caliptra_dpe::DpeProfile::P384Sha384;
    pub const PLATFORM_PROFILE: DefaultPlatformProfile = DefaultPlatformProfile::P384;
    pub fn new_crypto() -> caliptra_dpe_crypto::RustCryptoImpl {
        caliptra_dpe_crypto::RustCryptoImpl::new_ecc384()
    }
}

#[cfg(all(feature = "ml-dsa", not(feature = "p384")))]
mod profile {
    use super::*;
    pub const DPE_PROFILE: caliptra_dpe::DpeProfile = caliptra_dpe::DpeProfile::Mldsa87;
    pub const PLATFORM_PROFILE: DefaultPlatformProfile = DefaultPlatformProfile::Mldsa87;
    pub fn new_crypto() -> caliptra_dpe_crypto::RustCryptoImpl {
        caliptra_dpe_crypto::RustCryptoImpl::new_mldsa87()
    }
}

const SOCKET_PATH: &str = "/tmp/dpe-sim.socket";

fn handle_request(dpe: &mut DpeInstance, env: &mut dyn DpeEnv, stream: &mut UnixStream) {
    let mut buf = [0u8; 4096];
    let (locality, cmd) = {
        let len = stream.read(&mut buf).unwrap();
        (
            u32::from_le_bytes(buf[..4].try_into().unwrap()),
            &buf[4..len],
        )
    };

    trace!("----------------------------------");
    if let Ok(command) = dpe.deserialize_command(cmd) {
        trace!("| Locality `{locality:#x}` requested {command:x?}",);
    } else {
        trace!("| Locality `{locality:#010x}` requested invalid command. {cmd:02x?}")
    }
    trace!("|");

    let response = dpe.execute_serialized_command(env, locality, cmd).unwrap();

    let response_code = match response {
        Response::GetProfile(ref res) => res.resp_hdr.status,
        Response::InitCtx(ref res) => res.resp_hdr.status,
        Response::DeriveContext(ref res) => res.resp_hdr.status,
        Response::DeriveContextExportedCdi(ref res) => res.header.resp_hdr.status,
        Response::RotateCtx(ref res) => res.resp_hdr.status,
        Response::CertifyKey(ref res) => res.resp_hdr().status,
        Response::Sign(ref res) => res.resp_hdr().status,
        Response::DestroyCtx(ref resp_hdr) => resp_hdr.status,
        Response::GetCertificateChain(ref res) => res.resp_hdr.status,
        Response::UpdateContextMeasurement(ref res) => res.resp_hdr.status,
        Response::Error(ref resp_hdr) => resp_hdr.status,
    };
    // There are a few vendor error codes starting at 0x1000, so this can be a 2 bytes.
    trace!("| Response Code {response_code:#06x}");
    trace!("----------------------------------");

    let bytes = response.as_bytes_partial().unwrap();
    stream.write_all(bytes).unwrap();
}

fn cleanup() {
    if let Err(e) = fs::remove_file(SOCKET_PATH) {
        warn!("Unable to unlink {SOCKET_PATH}: {e}");
    }
}

/// Starts a DPE simulator that will receive commands and send responses over unix streams.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Supports simulation contexts.
    #[arg(long)]
    supports_simulation: bool,

    /// Supports the RECURSIVE extension to DeriveContext.
    #[arg(long)]
    supports_recursive: bool,

    /// Automatically initializes the default context.
    #[arg(long)]
    supports_auto_init: bool,

    /// Supports the RotateContextHandle command.
    #[arg(long)]
    supports_rotate_context: bool,

    /// Supports the X509 CertifyKey format.
    #[arg(long)]
    supports_x509: bool,

    /// Supports the CSR CertifyKey format.
    #[arg(long)]
    supports_csr: bool,

    /// Supports the INTERNAL_INPUT_INFO extension to DeriveContext
    #[arg(long)]
    supports_internal_info: bool,

    /// Supports the INTERNAL_INPUT_DICE extension to DeriveContext
    #[arg(long)]
    supports_internal_dice: bool,

    /// Supports the RETAIN_PARENT_CONTEXT extension to DeriveContext
    #[arg(long)]
    supports_retain_parent_context: bool,

    /// Supports the CDI_EXPORT extension to DeriveContext
    #[arg(long)]
    supports_cdi_export: bool,

    /// Supports the CertifyStableKey and SignStableKey vendor commands
    #[arg(long)]
    supports_stable_identity: bool,

    /// Mark DICE extensions as critical
    #[arg(long)]
    mark_dice_extensions_critical: bool,
}

fn main() -> std::io::Result<()> {
    env_logger::init();
    let args = Args::parse();

    let socket = Path::new(SOCKET_PATH);
    // Delete old socket if necessary
    if socket.exists() {
        cleanup();
    }

    let listener = UnixListener::bind(socket)?;

    ctrlc::set_handler(move || {
        cleanup();
        process::exit(0);
    })
    .unwrap();

    let mut support = Support::default();
    support.set(Support::SIMULATION, args.supports_simulation);
    support.set(Support::AUTO_INIT, args.supports_auto_init);
    support.set(Support::X509, args.supports_x509);
    support.set(Support::CSR, args.supports_csr);
    support.set(Support::RECURSIVE, args.supports_recursive);
    support.set(Support::ROTATE_CONTEXT, args.supports_rotate_context);
    support.set(Support::INTERNAL_DICE, args.supports_internal_dice);
    support.set(Support::INTERNAL_INFO, args.supports_internal_info);
    support.set(
        Support::RETAIN_PARENT_CONTEXT,
        args.supports_retain_parent_context,
    );
    support.set(Support::CDI_EXPORT, args.supports_cdi_export);
    support.set(Support::STABLE_IDENTITY, args.supports_stable_identity);

    let mut flags = DpeFlags::empty();
    flags.set(
        DpeFlags::MARK_DICE_EXTENSIONS_CRITICAL,
        args.mark_dice_extensions_critical,
    );

    let mut crypto = profile::new_crypto();
    let mut platform = DefaultPlatform(PLATFORM_PROFILE);
    let mut state = caliptra_dpe::State::new(support, flags);
    let mut env = DpeEnvImpl {
        crypto: &mut crypto,
        platform: &mut platform,
        state: &mut state,
    };
    let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE)
        .map_err(|err| Error::other(format!("{err:?} while creating new DPE instance")))?;

    info!("DPE listening to socket {SOCKET_PATH}");

    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                handle_request(&mut dpe, &mut env, &mut stream);
            }
            Err(err) => {
                error!("Failed to open socket: {err}");
                cleanup();
                break;
            }
        }
    }

    Ok(())
}
