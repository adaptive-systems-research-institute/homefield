//! The estate inputs to B.3. The caller reads policy before invoking this stage.

use chrono::{DateTime, Utc};
use num_bigint::BigUint;

use crate::{
    estate::snapshot::{Asset, ResolvedTarget, Snapshot},
    formats::{Document, FormatError},
};

#[derive(Debug, Eq, PartialEq)]
pub enum Reach {
    Known {
        count: BigUint,
        highest_criticality: u8,
    },
    Unknown,
}

impl Reach {
    pub fn count(&self) -> Option<&BigUint> {
        match self {
            Self::Known { count, .. } => Some(count),
            Self::Unknown => None,
        }
    }

    pub fn highest_criticality(&self) -> u8 {
        match self {
            Self::Known {
                highest_criticality,
                ..
            } => *highest_criticality,
            Self::Unknown => 3,
        }
    }

    /// Applies the B.3 step 5 reach condition to otherwise eligible grants.
    pub fn eligible_grants<'a, T>(&self, candidates: &'a [T]) -> &'a [T] {
        match self {
            Self::Known { .. } => candidates,
            Self::Unknown => &[],
        }
    }
}

#[derive(Debug)]
pub enum ReachStage<'a> {
    /// B.3 step 2 stops with A0 and no computed values.
    AdviseA0 { pause_unreadable: bool },
    Ready {
        target: ResolvedTarget<'a>,
        reach: Reach,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub enum ReachRefusal {
    InvalidRequest(FormatError),
    InvalidFacts(FormatError),
    UnreadableArgumentAsset { argument: String, id: String },
}

impl ReachRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::InvalidFacts(_) | Self::UnreadableArgumentAsset { .. } => "facts",
        }
    }
}

/// Check the request against its selected action type, then check pause before
/// reading the estate. A missing pause value means unreadable. A snapshot read
/// can yield a readable snapshot, an unavailable map, or nonconforming facts.
pub fn evaluate_reach<'a>(
    request: &Document,
    action_type: &Document,
    now: DateTime<Utc>,
    read_pause: impl FnOnce() -> Option<bool>,
    read_snapshot: impl FnOnce() -> Result<Option<&'a Snapshot>, FormatError>,
) -> Result<ReachStage<'a>, ReachRefusal> {
    request
        .validate_request_against(action_type)
        .map_err(ReachRefusal::InvalidRequest)?;
    let pause = read_pause();
    if pause != Some(false) {
        return Ok(ReachStage::AdviseA0 {
            pause_unreadable: pause.is_none(),
        });
    }

    let snapshot = read_snapshot().map_err(ReachRefusal::InvalidFacts)?;
    let (target, reach) = resolve_reach(request, action_type, now, snapshot)?;
    Ok(ReachStage::Ready { target, reach })
}

pub(super) fn resolve_reach<'a>(
    request: &Document,
    action_type: &Document,
    now: DateTime<Utc>,
    snapshot: Option<&'a Snapshot>,
) -> Result<(ResolvedTarget<'a>, Reach), ReachRefusal> {
    let request = request.value();
    let action = action_type.value();
    let arguments = action["arguments"]
        .as_object()
        .expect("validated argument types");
    for (name, kind) in arguments {
        if kind == "asset" {
            let id = request["arguments"][name]
                .as_str()
                .expect("validated asset argument");
            // The argument names an asset. Freshness grades the affected
            // assets and their facts, while the argument only needs identity.
            let asset = snapshot.and_then(|map| map.asset(id, now));
            check_asset(asset)?;
            if asset.is_none() {
                return Err(ReachRefusal::UnreadableArgumentAsset {
                    argument: name.clone(),
                    id: id.to_owned(),
                });
            }
        }
    }

    let target_id = request["target"].as_str().expect("validated target");
    let target = snapshot.map_or(ResolvedTarget::Unknown, |map| {
        map.resolve_target(target_id, now)
    });
    let mut reach = match target {
        ResolvedTarget::Registered(asset) => {
            check_asset(Some(asset))?;
            let map = snapshot.expect("registered target came from the snapshot");
            registered_reach(map, asset, action["reach"] == "dependents", now)?
        }
        ResolvedTarget::UnregisteredAddress(_) => Reach::Known {
            count: BigUint::from(1u8),
            highest_criticality: 0,
        },
        ResolvedTarget::Unknown => Reach::Unknown,
    };
    if let Reach::Known { count, .. } = &mut reach
        && let Some(name) = action["reach_count"].as_str()
    {
        let extra: BigUint = request["arguments"][name]
            .to_string()
            .parse()
            .expect("validated nonnegative integer");
        *count += extra;
    }
    Ok((target, reach))
}

fn check_asset(asset: Option<Asset<'_>>) -> Result<(), ReachRefusal> {
    if let Some(error) = asset.and_then(Asset::validation_error) {
        return Err(ReachRefusal::InvalidFacts(error.clone()));
    }
    Ok(())
}

fn registered_reach(
    snapshot: &Snapshot,
    target: Asset<'_>,
    include_dependents: bool,
    now: DateTime<Utc>,
) -> Result<Reach, ReachRefusal> {
    if !target.is_fresh() {
        return Ok(Reach::Unknown);
    }
    let mut highest_criticality = target.criticality().unwrap_or(3);
    let mut count = 1;
    if include_dependents {
        let Some(dependents) = snapshot
            .dependents(target.id(), now)
            .map_err(|error| ReachRefusal::InvalidFacts(error.clone()))?
        else {
            return Ok(Reach::Unknown);
        };
        count += dependents.len();
        for id in dependents {
            let asset = snapshot.asset(id, now).expect("fresh dependent");
            highest_criticality = highest_criticality.max(asset.criticality().unwrap_or(3));
        }
    }
    Ok(Reach::Known {
        count: BigUint::from(count),
        highest_criticality,
    })
}
