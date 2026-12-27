//! Inventory and readiness for decoys on installer-verified owned systems.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use crate::estate::snapshot::Snapshot;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlacementBlock {
    OwnershipUnverified,
    RegistrationMissing,
    RegistrationUnreadable,
}

/// Status of a consumer outside the mandatory first-party inventory path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SkipCoverage {
    Verified,
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InventoryGap<'a> {
    pub consumer: &'a str,
}

pub struct DecoyInventory<'a> {
    estate: &'a Snapshot,
    owned_assets: &'a BTreeSet<String>,
    now: DateTime<Utc>,
}

impl<'a> DecoyInventory<'a> {
    /// Ownership is established by the installer independently of the
    /// observation. The record's owner field names its responsible person.
    pub fn new(
        estate: &'a Snapshot,
        owned_assets: &'a BTreeSet<String>,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            estate,
            owned_assets,
            now,
        }
    }

    /// Inventory readiness is a prerequisite to placement.
    pub fn placement_ready(&self, id: &str) -> Result<(), PlacementBlock> {
        if !self.owned_assets.contains(id) {
            return Err(PlacementBlock::OwnershipUnverified);
        }
        registered(self.estate, id, self.now)
    }

    pub fn coverage_gaps<'b>(
        &self,
        consumers: impl IntoIterator<Item = (&'b str, SkipCoverage)>,
    ) -> Vec<InventoryGap<'b>> {
        if !self.estate.assets(self.now).any(|asset| asset.is_decoy()) {
            return Vec::new();
        }
        consumers
            .into_iter()
            .filter(|(_, coverage)| *coverage == SkipCoverage::Unverified)
            .map(|(consumer, _)| InventoryGap { consumer })
            .collect()
    }
}

pub(super) fn registered(
    estate: &Snapshot,
    id: &str,
    now: DateTime<Utc>,
) -> Result<(), PlacementBlock> {
    let asset = estate
        .asset(id, now)
        .ok_or(PlacementBlock::RegistrationMissing)?;
    if !asset.is_fresh() {
        return Err(PlacementBlock::RegistrationUnreadable);
    }
    if !asset.is_decoy() {
        return Err(PlacementBlock::RegistrationMissing);
    }
    Ok(())
}
