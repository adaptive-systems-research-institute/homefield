//! Compute reversibility and the first matching regret predicate in core §7.

use num_bigint::BigUint;

use crate::{
    catalog::{ActionType, Restore},
    estate::snapshot::ResolvedTarget,
    formats::{Document, FormatError, Kind, Problem, Value},
    gate::{
        reach::Reach,
        strength::{CountedFindings, Strength},
    },
};

#[derive(Debug)]
pub struct BandThresholds {
    short_lease_seconds: BigUint,
    small_reach: BigUint,
    wide_reach: BigUint,
}

impl BandThresholds {
    /// Load the boundaries from the defaults in force after policy verification.
    pub fn from_authenticated_defaults(defaults: &Document) -> Result<Self, FormatError> {
        if defaults.kind() != Kind::Defaults {
            return Err(FormatError::new(
                Some(defaults.kind()),
                "/kind",
                Problem::Invalid,
                "expected defaults",
            ));
        }
        let bands = &defaults.value()["bands"];
        Ok(Self {
            short_lease_seconds: duration_seconds(text(&bands["short_lease"]))
                .expect("validated short lease threshold"),
            small_reach: bands["small_reach"]
                .to_string()
                .parse()
                .expect("validated small reach threshold"),
            wide_reach: bands["wide_reach"]
                .to_string()
                .parse()
                .expect("validated wide reach threshold"),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Band {
    Low,
    Moderate,
    High,
}

impl Band {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::High => "high",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegretPredicate {
    OutsideNotice,
    UnknownReach,
    CriticalityThree,
    CoordinatedUndo,
    NoRestoreAndValueDestroyed,
    WideReach,
    Read,
    ShortAutomaticUndo,
    MechanicalWithoutValueLoss,
    ModerateFallback,
}

impl RegretPredicate {
    pub fn band(self) -> Band {
        match self {
            Self::OutsideNotice
            | Self::UnknownReach
            | Self::CriticalityThree
            | Self::CoordinatedUndo
            | Self::NoRestoreAndValueDestroyed
            | Self::WideReach => Band::High,
            Self::Read | Self::ShortAutomaticUndo | Self::MechanicalWithoutValueLoss => Band::Low,
            Self::ModerateFallback => Band::Moderate,
        }
    }

    pub fn explanation(self) -> &'static str {
        match self {
            Self::OutsideNotice => "the write leaves a notice outside the organization",
            Self::UnknownReach => "the write has unknown reach",
            Self::CriticalityThree => "the write reaches an asset graded at criticality 3",
            Self::CoordinatedUndo => "undoing the write requires coordination",
            Self::NoRestoreAndValueDestroyed => {
                "the write destroys value and has no computed restore"
            }
            Self::WideReach => "the write reaches more than the wide-reach threshold",
            Self::Read => "the action changes no state",
            Self::ShortAutomaticUndo => {
                "the write has exact automatic undo, a short lease, small reach, limited disruption and criticality at most 1"
            }
            Self::MechanicalWithoutValueLoss => {
                "the write destroys nothing of value, has mechanical strength and reaches criticality at most 1"
            }
            Self::ModerateFallback => {
                "the write meets neither the high nor the low band predicates"
            }
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct ReversibilityProfile<'a> {
    pub restore: Restore,
    pub persistence: &'a str,
    pub undo_effort: &'a str,
    pub undo_window: &'a str,
    pub loss_while_in_force: &'a str,
    pub residue: &'a [Value],
}

#[derive(Debug)]
pub struct Regret<'a> {
    pub reversibility: ReversibilityProfile<'a>,
    pub disruption: &'a str,
    pub destroys_value: bool,
    pub predicate: RegretPredicate,
}

/// Grade the selected catalog action for the same target and pass used to
/// compute reach and strength. Preparation reads only fresh facts on that target.
pub fn grade_regret<'a>(
    action: &'a ActionType,
    target: ResolvedTarget<'_>,
    reach: &Reach,
    counted: &CountedFindings<'_>,
    strength: Strength,
    thresholds: &BandThresholds,
) -> Regret<'a> {
    let declaration = action.document().value();
    let undo = &declaration["reversibility"];
    let prepared = action.prepared_restore(|name| match target {
        ResolvedTarget::Registered(asset) => asset.attribute(name),
        _ => None,
    });
    let target_type = target.attribute("type");
    let tested = target_type.as_deref().is_some_and(|kind| {
        undo["tested_on"]
            .as_array()
            .expect("validated tested-on list")
            .contains(kind)
    });
    let restore = match (tested, prepared) {
        (true, restore) => restore,
        (false, Restore::Exact) => Restore::Partial,
        (false, Restore::Partial | Restore::None) => Restore::None,
    };
    let reversibility = ReversibilityProfile {
        restore,
        persistence: text(&undo["persistence"]),
        undo_effort: text(&undo["undo_effort"]),
        undo_window: text(&undo["undo_window"]),
        loss_while_in_force: text(&declaration["loss_while_in_force"]),
        residue: declaration["residue"]
            .as_array()
            .expect("validated residue"),
    };
    let disruption = match text(&declaration["disruption"]) {
        "one" if target.has_dependents() != Some(false) => "service",
        declared => declared,
    };
    let exceptions = declaration["no_value_for"]
        .as_array()
        .expect("validated value exceptions");
    let destroys_value = declaration["destroys_value"] == true
        && !counted
            .documents()
            .any(|finding| exceptions.contains(&finding.value()["class"]));
    let mut result = Regret {
        reversibility,
        disruption,
        destroys_value,
        predicate: RegretPredicate::Read,
    };
    if declaration["changes_state"] == true {
        result.predicate = write_predicate(
            &result,
            reach,
            strength,
            text(&declaration["lease"]),
            thresholds,
        );
    }
    result
}

fn write_predicate(
    result: &Regret<'_>,
    reach: &Reach,
    strength: Strength,
    lease: &str,
    thresholds: &BandThresholds,
) -> RegretPredicate {
    use RegretPredicate::*;

    let profile = &result.reversibility;
    if profile
        .residue
        .iter()
        .any(|value| value == "outside_notice")
    {
        return OutsideNotice;
    }
    let Some(count) = reach.count() else {
        return UnknownReach;
    };
    let criticality = reach.highest_criticality();
    if criticality == 3 {
        return CriticalityThree;
    }
    if profile.undo_effort == "coordination" {
        return CoordinatedUndo;
    }
    if profile.restore == Restore::None && result.destroys_value {
        return NoRestoreAndValueDestroyed;
    }
    if count > &thresholds.wide_reach {
        return WideReach;
    }
    if criticality <= 1 {
        if profile.restore == Restore::Exact
            && profile.undo_effort == "automatic"
            && matches!(result.disruption, "none" | "outside" | "one")
            && count <= &thresholds.small_reach
            && duration_seconds(lease)
                .is_some_and(|seconds| seconds <= thresholds.short_lease_seconds)
        {
            return ShortAutomaticUndo;
        }
        if !result.destroys_value && strength == Strength::Mechanical {
            return MechanicalWithoutValueLoss;
        }
    }
    ModerateFallback
}

fn text(value: &Value) -> &str {
    value.as_str().expect("validated string")
}

pub(super) fn duration_seconds(duration: &str) -> Option<BigUint> {
    if duration == "none" {
        return None;
    }
    let (digits, unit) = duration.split_at(duration.len() - 1);
    let seconds_per_unit: u32 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => unreachable!("validated duration unit"),
    };
    Some(digits.parse::<BigUint>().expect("validated duration") * seconds_per_unit)
}
