// Licensed under the Apache-2.0 license.
use crate::TCI_SIZE;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};
use zeroize::Zeroize;

#[repr(C, align(4))]
#[derive(
    Default, Copy, Clone, IntoBytes, FromBytes, PartialEq, Eq, KnownLayout, Immutable, Zeroize,
)]
pub struct TciNodeData {
    pub tci_type: u32,
    pub tci_cumulative: TciMeasurement,
    pub tci_current: TciMeasurement,
    pub locality: u32,
    pub svn: u32,
}

impl TciNodeData {
    /// Size of [`Self::stable_cdi_info`].
    pub const STABLE_CDI_INFO_SIZE: usize = 26;

    pub const fn new() -> TciNodeData {
        TciNodeData {
            tci_type: 0,
            tci_cumulative: TciMeasurement([0; TCI_SIZE]),
            tci_current: TciMeasurement([0; TCI_SIZE]),
            locality: 0,
            svn: 0,
        }
    }

    /// Node encoding for `ocp.derive.stable-cdi-*`, using this node's SVN as its Stable SVN.
    ///
    /// `LE32(len(VENDOR)) || LE32(len(MODEL)) || LE32(TYPE) || LE32(SVN) || "DPE_STABLE"`. This
    /// implementation records no Vendor or Model, so both have length 0.
    pub fn stable_cdi_info(&self) -> [u8; Self::STABLE_CDI_INFO_SIZE] {
        let mut info = [0u8; Self::STABLE_CDI_INFO_SIZE];
        info[8..12].copy_from_slice(&self.tci_type.to_le_bytes());
        info[12..16].copy_from_slice(&self.svn.to_le_bytes());
        info[16..].copy_from_slice(b"DPE_STABLE");
        info
    }
}

#[repr(transparent)]
#[derive(
    Copy, Clone, Debug, IntoBytes, FromBytes, KnownLayout, Immutable, PartialEq, Eq, Zeroize,
)]
pub struct TciMeasurement(pub [u8; TCI_SIZE]);

impl Default for TciMeasurement {
    fn default() -> Self {
        Self([0; TCI_SIZE])
    }
}
