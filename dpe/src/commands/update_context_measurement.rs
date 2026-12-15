// Licensed under the Apache-2.0 license.

//! UpdateContextMeasurement is a vendor command that allows the holder of a parent context
//! handle to update the TCI measurement of a child context. It is semantically equivalent
//! to DeriveContext with RECURSIVE set, but authorizes the update via parent ownership
//! rather than child context ownership. Unlike DeriveContext(RECURSIVE=true), this command
//! bypasses the ALLOW_RECURSIVE check on the child; authorization comes from the parent handle.
//!
//! The command also sets the child's SVN to the value supplied by the parent. That SVN is the
//! one reported in TcbInfo and used as the Stable SVN of the stable CDI. DPE applies no policy
//! to it: the caller is responsible for deciding which SVN values are acceptable.
//!
//! Command ID: 0x80000000 (first vendor command slot).

use super::CommandExecution;
use crate::{
    context::ContextState,
    dpe_instance::{DpeEnv, DpeInstance},
    error::{DpeErrorCode, InternalErrorCode},
    response::UpdateContextMeasurementResp,
    tci::TciMeasurement,
};
#[cfg(feature = "cfi")]
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_dpe_response_buffer::ResponseBuffer;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// ABI input structure for UpdateContextMeasurement.
///
/// Wire layout (after CommandHdr):
/// | Offset    | Type       | Name              | Description                          |
/// |-----------|------------|-------------------|--------------------------------------|
/// | 0x00      | BYTES[16]  | parent_handle     | Handle of the parent context.        |
/// | 0x10      | HASH       | data              | New TCI measurement data.            |
/// | 0x10+H    | U32        | reserved          | Reserved; must be zero.              |
/// | 0x14+H    | U32        | tci_type          | INPUT_TYPE identifying the child.    |
/// | 0x18+H    | U32        | svn               | New SVN of the child context.        |
#[repr(C, align(4))]
#[derive(Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct UpdateContextMeasurementCmd {
    /// Handle of the parent context. Must not be the default handle.
    pub parent_handle: crate::context::ContextHandle,
    /// New TCI measurement to extend into the child context.
    pub data: TciMeasurement,
    /// Reserved bitfield; must be zero.
    pub reserved: u32,
    /// Identifies the direct child of parent_handle to update (matched by tci_type).
    pub tci_type: u32,
    /// New SVN of the child context. Replaces the SVN set by DeriveContext.
    pub svn: u32,
}

impl CommandExecution for UpdateContextMeasurementCmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    fn execute_serialized(
        &self,
        dpe: &mut DpeInstance,
        env: &mut dyn DpeEnv,
        locality: u32,
        out: &mut dyn ResponseBuffer,
    ) -> Result<usize, DpeErrorCode> {
        // PARENT_CONTEXT_HANDLE must not be the default (null) handle.
        if self.parent_handle.is_default() {
            return Err(DpeErrorCode::InvalidArgument);
        }

        // PARENT_CONTEXT_HANDLE must exist in the caller's locality.
        // Any failure (handle not found or wrong locality) => InvalidParentLocality.
        let parent_idx = env
            .state()
            .get_active_context_pos(&self.parent_handle, locality)
            .map_err(|_| DpeErrorCode::InvalidParentLocality)?;

        // Identify the direct child of parent_handle by INPUT_TYPE (tci_type).
        // Children is a Copy type so this does not hold a borrow on env.state().
        let parent_children = env
            .state()
            .contexts
            .get(parent_idx)
            .ok_or(DpeErrorCode::from(InternalErrorCode::ContextIndexOob))?
            .children;
        let child_idx = parent_children
            .iter()
            .find(|&idx| {
                env.state()
                    .contexts
                    .get(idx)
                    .map(|ctx| {
                        ctx.state == ContextState::Active && ctx.tci.tci_type == self.tci_type
                    })
                    .unwrap_or(false)
            })
            .ok_or(DpeErrorCode::InvalidArgument)?;

        // Copy the child context for mutation to avoid touching internal state on error.
        let mut tmp_child = *env
            .state()
            .contexts
            .get(child_idx)
            .ok_or(DpeErrorCode::from(InternalErrorCode::ChildIndexOob))?;
        // The child's locality authorizes the TCI update (parent provides the authorization).
        let child_locality = tmp_child.locality;

        // Extend the child's TCI: tci_cumulative = HASH(tci_cumulative || INPUT_DATA).
        dpe.add_tci_measurement(env.crypto(), &mut tmp_child, &self.data, child_locality)?;
        tmp_child.tci.svn = self.svn;

        // Rotate the parent handle; parent is always retained (as if RETAIN_PARENT_CONTEXT).
        let mut tmp_parent = *env
            .state()
            .contexts
            .get(parent_idx)
            .ok_or(DpeErrorCode::from(InternalErrorCode::ContextIndexOob))?;
        dpe.roll_onetime_use_handle(env, &mut tmp_parent)?;
        *env.state()
            .contexts
            .get_mut(parent_idx)
            .ok_or(DpeErrorCode::from(InternalErrorCode::ContextIndexOob))? = tmp_parent;

        // Rotate the child handle.
        dpe.roll_onetime_use_handle(env, &mut tmp_child)?;

        // Commit the updated child context (TCI + rotated handle) atomically.
        *env.state()
            .contexts
            .get_mut(child_idx)
            .ok_or(DpeErrorCode::from(InternalErrorCode::ChildIndexOob))? = tmp_child;

        let resp = UpdateContextMeasurementResp {
            resp_hdr: dpe.response_hdr(DpeErrorCode::NoError),
            new_context_handle: tmp_child.handle,
            new_parent_context_handle: tmp_parent.handle,
        };
        let bytes = resp.as_bytes();
        out.write_at(0, bytes)
            .map_err(|_| DpeErrorCode::InvalidResponseBuf)?;
        Ok(bytes.len())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::dpe_instance::tests::DPE_PROFILE;
    use crate::{
        commands::{
            rotate_context::{RotateCtxCmd, RotateCtxFlags},
            DeriveContextCmd, DeriveContextFlags,
        },
        context::ContextHandle,
        dpe_instance::{tests::TEST_LOCALITIES, DpeInstance},
        error::DpeErrorCode,
        response::Response,
        support::Support,
        test_env, DpeFlags, State, TCI_SIZE,
    };
    use caliptra_cfi_lib::CfiCounter;

    /// Helper: create a default root context and derive a non-default child with the given tci_type.
    /// Returns (parent_handle, child_handle) after rotating the parent to non-default.
    fn setup_parent_and_child(
        dpe: &mut DpeInstance,
        env: &mut impl crate::dpe_instance::DpeEnv,
        tci_type: u32,
    ) -> (ContextHandle, ContextHandle) {
        // Rotate default handle to a non-default handle so we can use RetainParentContext.
        let parent_handle = match (RotateCtxCmd {
            handle: ContextHandle::default(),
            flags: RotateCtxFlags::empty(),
        })
        .execute(dpe, env, TEST_LOCALITIES[0])
        .unwrap()
        {
            Response::RotateCtx(resp) => resp.handle,
            _ => panic!("unexpected response"),
        };
        // Derive a child, retaining the parent so both handles are live.
        // DeriveContext with RETAIN_PARENT_CONTEXT rotates the parent handle;
        // capture the new parent handle from resp.parent_handle.
        let resp = match (DeriveContextCmd {
            handle: parent_handle,
            flags: DeriveContextFlags::RETAIN_PARENT_CONTEXT | DeriveContextFlags::INPUT_ALLOW_X509,
            tci_type,
            ..Default::default()
        })
        .execute(dpe, env, TEST_LOCALITIES[0])
        .unwrap()
        {
            Response::DeriveContext(resp) => resp,
            _ => panic!("unexpected response"),
        };
        (resp.parent_handle, resp.handle)
    }

    #[test]
    fn test_update_context_measurement_success() {
        CfiCounter::reset_for_test();
        let mut state = State::new(
            Support::AUTO_INIT
                | Support::RETAIN_PARENT_CONTEXT
                | Support::ROTATE_CONTEXT
                | Support::X509,
            DpeFlags::empty(),
        );
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let (parent_handle, child_handle) = setup_parent_and_child(&mut dpe, &mut env, 1);

        let child_idx = env
            .state
            .get_active_context_pos(&child_handle, TEST_LOCALITIES[0])
            .unwrap();
        let tci_before = env.state.contexts[child_idx].tci.tci_cumulative;

        let resp = match (UpdateContextMeasurementCmd {
            parent_handle,
            data: TciMeasurement([0xab; TCI_SIZE]),
            reserved: 0,
            tci_type: 1,
            svn: 0,
        }
        .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        .unwrap())
        {
            Response::UpdateContextMeasurement(resp) => resp,
            _ => panic!("unexpected response"),
        };

        // Handles must have been rotated.
        assert_ne!(resp.new_context_handle, child_handle);
        assert_ne!(resp.new_parent_context_handle, parent_handle);

        // TCI cumulative must have changed.
        let new_child_idx = env
            .state
            .get_active_context_pos(&resp.new_context_handle, TEST_LOCALITIES[0])
            .unwrap();
        assert_ne!(
            env.state.contexts[new_child_idx].tci.tci_cumulative,
            tci_before
        );
    }

    #[test]
    fn test_default_parent_handle_rejected() {
        CfiCounter::reset_for_test();
        let mut state = State::new(Support::AUTO_INIT, DpeFlags::empty());
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        assert_eq!(
            Err(DpeErrorCode::InvalidArgument),
            UpdateContextMeasurementCmd {
                parent_handle: ContextHandle::default(),
                data: TciMeasurement([0; TCI_SIZE]),
                reserved: 0,
                tci_type: 0,
                svn: 0,
            }
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        );
    }

    #[test]
    fn test_unknown_parent_handle_rejected() {
        CfiCounter::reset_for_test();
        let mut state = State::new(Support::AUTO_INIT, DpeFlags::empty());
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        assert_eq!(
            Err(DpeErrorCode::InvalidParentLocality),
            UpdateContextMeasurementCmd {
                parent_handle: ContextHandle([0xde; ContextHandle::SIZE]),
                data: TciMeasurement([0; TCI_SIZE]),
                reserved: 0,
                tci_type: 0,
                svn: 0,
            }
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        );
    }

    #[test]
    fn test_unknown_tci_type_rejected() {
        CfiCounter::reset_for_test();
        let mut state = State::new(
            Support::AUTO_INIT
                | Support::RETAIN_PARENT_CONTEXT
                | Support::ROTATE_CONTEXT
                | Support::X509,
            DpeFlags::empty(),
        );
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let (parent_handle, _child_handle) = setup_parent_and_child(&mut dpe, &mut env, 1);

        // tci_type=99 does not match any child.
        assert_eq!(
            Err(DpeErrorCode::InvalidArgument),
            UpdateContextMeasurementCmd {
                parent_handle,
                data: TciMeasurement([0; TCI_SIZE]),
                reserved: 0,
                tci_type: 99,
                svn: 0,
            }
            .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        );
    }

    #[test]
    fn test_svn_updated() {
        CfiCounter::reset_for_test();
        let mut state = State::new(
            Support::AUTO_INIT
                | Support::RETAIN_PARENT_CONTEXT
                | Support::ROTATE_CONTEXT
                | Support::X509,
            DpeFlags::empty(),
        );
        test_env!(env, &mut state);
        let mut dpe = DpeInstance::new(&mut env, DPE_PROFILE).unwrap();

        let (parent_handle, child_handle) = setup_parent_and_child(&mut dpe, &mut env, 1);
        let child_idx = env
            .state
            .get_active_context_pos(&child_handle, TEST_LOCALITIES[0])
            .unwrap();
        assert_eq!(0, env.state.contexts[child_idx].tci.svn);

        let resp = match (UpdateContextMeasurementCmd {
            parent_handle,
            data: TciMeasurement([0; TCI_SIZE]),
            reserved: 0,
            tci_type: 1,
            svn: 7,
        })
        .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        .unwrap()
        {
            Response::UpdateContextMeasurement(resp) => resp,
            _ => panic!("unexpected response"),
        };
        let child_idx = env
            .state
            .get_active_context_pos(&resp.new_context_handle, TEST_LOCALITIES[0])
            .unwrap();
        assert_eq!(7, env.state.contexts[child_idx].tci.svn);

        // DPE applies no SVN policy: the SVN may also decrease.
        let resp = match (UpdateContextMeasurementCmd {
            parent_handle: resp.new_parent_context_handle,
            data: TciMeasurement([0; TCI_SIZE]),
            reserved: 0,
            tci_type: 1,
            svn: 3,
        })
        .execute(&mut dpe, &mut env, TEST_LOCALITIES[0])
        .unwrap()
        {
            Response::UpdateContextMeasurement(resp) => resp,
            _ => panic!("unexpected response"),
        };
        let child_idx = env
            .state
            .get_active_context_pos(&resp.new_context_handle, TEST_LOCALITIES[0])
            .unwrap();
        assert_eq!(3, env.state.contexts[child_idx].tci.svn);
    }
}
