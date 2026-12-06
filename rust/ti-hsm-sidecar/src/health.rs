/*
 * Copyright (Change Date see Readme), gematik GmbH
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be approved by the
 * European Commission – subsequent versions of the EUPL (the "Licence").
 * You may not use this work except in compliance with the Licence.
 *
 * You find a copy of the Licence in the "Licence" file or at
 * https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either expressed or implied.
 * In case of changes by gematik find details in the "Readme" file.
 *
 * See the Licence for the specific language governing permissions and limitations under the Licence.
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik,
 * find details in the "Readme" file.
 */

//! The sidecar's health as probes and clients read it (servers.md rule 31): kept from the
//! background check, never asked of the token by a probe. The state has no clock of its
//! own; whoever records or reads passes the instant, so that its rules are tested without
//! waiting.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How many intervals a check stays current. A check older than that means the background
/// check stopped running, which is no evidence that the token answers.
const CURRENT_FOR: u32 = 3;

/// The outcome of one background check: whether the sidecar can serve, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Whether the token answers, or every session is busy answering others.
    pub serving: bool,
    /// What answered or failed, as the backend says it: the operation, the key and the
    /// PKCS#11 return code, never data, a PIN or key material.
    pub reason: String,
}

/// A change of the health state: the first state after start, a change between serving and
/// not serving, or the end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The state before, `None` for the first state after start.
    pub from: Option<bool>,
    /// The state now.
    pub to: bool,
    /// Why, from the check that found it, or that the sidecar is ending.
    pub reason: String,
}

struct Checked {
    serving: bool,
    at: Instant,
}

struct Inner {
    last: Option<Checked>,
    ending: bool,
}

/// The health the background check keeps and every probe reads.
pub struct HealthState {
    interval: Duration,
    inner: Mutex<Inner>,
}

impl HealthState {
    /// A state nobody has checked yet, for a check every `interval`.
    #[must_use]
    pub fn new(interval: Duration) -> HealthState {
        HealthState {
            interval,
            inner: Mutex::new(Inner {
                last: None,
                ending: false,
            }),
        }
    }

    /// Keeps `outcome`, found at `at`, and returns the change it makes, if any. Once the
    /// sidecar is ending nothing changes back.
    pub fn record(&self, outcome: Outcome, at: Instant) -> Option<Change> {
        let mut inner = self.lock();
        let from = inner.last.as_ref().map(|last| last.serving);
        inner.last = Some(Checked {
            serving: outcome.serving,
            at,
        });
        if inner.ending || from == Some(outcome.serving) {
            return None;
        }
        Some(Change {
            from,
            to: outcome.serving,
            reason: outcome.reason,
        })
    }

    /// Marks the sidecar ending: from now on it is not serving, whatever a check finds, so
    /// that it leaves its Service while its listener still answers. The change, if it was
    /// serving.
    pub fn end(&self) -> Option<Change> {
        let mut inner = self.lock();
        let was = inner.last.as_ref().map(|last| last.serving);
        let first = !inner.ending;
        inner.ending = true;
        (first && was == Some(true)).then(|| Change {
            from: Some(true),
            to: false,
            reason: "the sidecar is ending".to_owned(),
        })
    }

    /// Whether the sidecar serves at `now`: checked, the last check found the token
    /// answering, that check is younger than three intervals, and the sidecar is not ending.
    #[must_use]
    pub fn serving(&self, now: Instant) -> bool {
        let inner = self.lock();
        !inner.ending
            && inner.last.as_ref().is_some_and(|last| {
                last.serving && now.saturating_duration_since(last.at) < self.interval * CURRENT_FOR
            })
    }

    /// Whether the sidecar is ending.
    #[must_use]
    pub fn ending(&self) -> bool {
        self.lock().ending
    }

    // The lock is held only to read or replace a few fields, which do not panic.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERVAL: Duration = Duration::from_secs(5);

    fn outcome(serving: bool) -> Outcome {
        Outcome {
            serving,
            reason: if serving { "answers" } else { "away" }.to_owned(),
        }
    }

    /// servers.md rule 31: before the first check the sidecar does not serve; afterwards it
    /// serves as the last check found.
    #[test]
    fn servers_rule_31_the_state_is_the_last_check() {
        let state = HealthState::new(INTERVAL);
        let start = Instant::now();
        assert!(!state.serving(start));
        state.record(outcome(true), start);
        assert!(state.serving(start));
        state.record(outcome(false), start + INTERVAL);
        assert!(!state.serving(start + INTERVAL));
    }

    /// servers.md rule 31, TASK-426 #1: a check older than three intervals is no evidence;
    /// the sidecar then reports not serving, as when the background check stalls.
    #[test]
    fn task_426_1_a_state_older_than_three_intervals_is_not_serving() {
        let state = HealthState::new(INTERVAL);
        let at = Instant::now();
        state.record(outcome(true), at);
        assert!(state.serving(at + INTERVAL * 299 / 100));
        assert!(!state.serving(at + INTERVAL * 3));
    }

    /// servers.md rule 31, TASK-405 #1: the first state and each change are reported once,
    /// with the reason of the check that found them; a check that finds the same is not.
    #[test]
    fn servers_rule_31_each_change_of_the_state_is_reported_once() {
        let state = HealthState::new(INTERVAL);
        let at = Instant::now();
        let changes: Vec<_> = [true, true, false, false, true]
            .into_iter()
            .map(|serving| state.record(outcome(serving), at))
            .collect();
        let change = |from, to: bool| {
            Some(Change {
                from,
                to,
                reason: outcome(to).reason,
            })
        };
        assert_eq!(
            changes,
            [
                change(None, true),
                None,
                change(Some(true), false),
                None,
                change(Some(false), true),
            ]
        );
    }

    /// TASK-426 #2: ending turns the sidecar not serving at once and for good, reported once.
    #[test]
    fn task_426_2_ending_is_not_serving_for_good() {
        let state = HealthState::new(INTERVAL);
        let at = Instant::now();
        state.record(outcome(true), at);
        assert_eq!(
            state.end(),
            Some(Change {
                from: Some(true),
                to: false,
                reason: "the sidecar is ending".to_owned(),
            })
        );
        assert!(state.ending());
        assert!(!state.serving(at));
        assert_eq!(state.end(), None);
        assert_eq!(state.record(outcome(true), at), None);
        assert!(!state.serving(at));
    }

    /// TASK-426 #2: a sidecar that was not serving reports no change when it ends.
    #[test]
    fn task_426_2_ending_while_not_serving_is_no_change() {
        assert_eq!(HealthState::new(INTERVAL).end(), None);
        let state = HealthState::new(INTERVAL);
        state.record(outcome(false), Instant::now());
        assert_eq!(state.end(), None);
    }
}
