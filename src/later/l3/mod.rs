//! L3 time conditions over a read-only estate observation and the gate clock.

use chrono::{DateTime, Datelike, NaiveTime, Utc};
use chrono_tz::Tz;

use crate::{estate::snapshot::Snapshot, formats::Value, gate::conditions::ConditionFailure};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Condition {
    WorkingHours,
    SomeoneOnCall,
    NoChangeFreeze,
}

impl Condition {
    pub(crate) fn from_grant(grant: &Value) -> Vec<Self> {
        grant["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|condition| match condition.as_str() {
                Some("working_hours") => Self::WorkingHours,
                Some("someone_on_call") => Self::SomeoneOnCall,
                Some("no_change_freeze") => Self::NoChangeFreeze,
                _ => unreachable!("validated L3 condition"),
            })
            .collect()
    }
}

#[derive(Debug)]
pub(crate) struct WorkingHours {
    zone: Tz,
    days: Vec<chrono::Weekday>,
    from: NaiveTime,
    to: NaiveTime,
}

impl WorkingHours {
    // The schema has checked the shape, the days and the HH:MM syntax.
    pub(crate) fn parse(value: &Value) -> Result<Self, (&'static str, &'static str)> {
        let zone = value["zone"]
            .as_str()
            .unwrap()
            .parse()
            .map_err(|_| ("zone", "expected an IANA time zone"))?;
        let days = value["days"]
            .as_array()
            .unwrap()
            .iter()
            .map(|day| day.as_str().unwrap().parse().expect("validated weekday"))
            .collect();
        let time = |field: &str| {
            NaiveTime::parse_from_str(value[field].as_str().unwrap(), "%H:%M")
                .expect("validated local time")
        };
        let from = time("from");
        let to = time("to");
        if from >= to {
            return Err(("to", "must be after from on the same day"));
        }
        Ok(Self {
            zone,
            days,
            from,
            to,
        })
    }

    fn contains(&self, now: DateTime<Utc>) -> bool {
        let local = now.with_timezone(&self.zone);
        self.days.contains(&local.weekday()) && (self.from..self.to).contains(&local.time())
    }
}

pub(crate) struct Schedule<'a> {
    pub(crate) now: DateTime<Utc>,
    pub(crate) working_hours: Option<&'a WorkingHours>,
    pub(crate) estate: Option<&'a Snapshot>,
}

impl Schedule<'_> {
    pub(crate) fn matches(&self, conditions: &[Condition]) -> Result<bool, ConditionFailure> {
        let mut all_hold = true;
        for condition in conditions {
            let holds = match condition {
                Condition::WorkingHours => self
                    .working_hours
                    .ok_or_else(|| missing("working_hours"))?
                    .contains(self.now),
                Condition::SomeoneOnCall => self.boolean("source:on-call", "someone_on_call")?,
                Condition::NoChangeFreeze => {
                    !self.boolean("source:change-freeze", "change_freeze")?
                }
            };
            all_hold &= holds;
        }
        Ok(all_hold)
    }

    fn boolean(&self, source: &str, name: &str) -> Result<bool, ConditionFailure> {
        let asset = self
            .estate
            .and_then(|estate| estate.asset(source, self.now))
            .filter(|asset| asset.record()["type"] == "source")
            .ok_or_else(|| missing(name))?;
        let fact = asset
            .fact(name)
            .filter(|fact| fact["source"] == source)
            .ok_or_else(|| missing(name))?;
        let observed_by_now = |record: &Value| {
            record["confirmed"]
                .as_str()
                .unwrap()
                .parse::<DateTime<Utc>>()
                .unwrap()
                <= self.now
        };
        if !asset.is_fresh()
            || !asset.fact_is_fresh(fact)
            || !observed_by_now(asset.record())
            || !observed_by_now(fact)
        {
            return Err(ConditionFailure::StaleFact { name: name.into() });
        }
        fact["value"].as_bool().ok_or(ConditionFailure::Evaluation)
    }
}

fn missing(name: &str) -> ConditionFailure {
    ConditionFailure::MissingFact { name: name.into() }
}
