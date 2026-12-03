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

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use cryptoki::context::Pkcs11;
use cryptoki::error::RvError;
use cryptoki::types::AuthPin;

use crate::pkcs11::{Error, Module, Token, initialise, open_on, slot_of};

/// How often, at most, the pool initialises a module again that lost its HSM: often enough
/// to be back within a health interval, rarely enough not to hammer an HSM that is away.
const REINITIALISE_INTERVAL: Duration = Duration::from_secs(1);

/// A fixed number of logged-in sessions on one token, lent to one caller at a time.
///
/// A PKCS#11 session runs one operation at a time, so the sessions are what bounds how many
/// operations the token sees at once; their number is what the token's limits and licence
/// allow, not what the callers want. A caller that finds none free within its wait is
/// refused with [`Error::Busy`], so that a slow token makes callers fail rather than queue
/// without bound.
///
/// A key found through one session is used through any other: PKCS#11 gives a token object
/// the same handle in every session of the application.
///
/// A session the token lost ([`Error::session_lost`]: a restart of a network HSM, a dropped
/// link, a logout), or one an operation failed on ([`Token::unsettled`]), is replaced by a new
/// one, logged in again, when it comes back to the pool. The call that met the loss fails;
/// the next one, or the next health check, gets the new session.
///
/// When no new session can be opened because the module lost its HSM ([`Error::module_lost`]:
/// `p11-kit-client.so` after its server restarted, a module whose link broke), the pool
/// initialises the module again: it waits for the calls in flight, finalises and initialises
/// the module, finds the token's slot again by its label and opens its sessions again, at
/// most once a second. While that fails the pool answers at once that
/// the HSM is away, so health reports NOT_SERVING rather than busy, and it tries again with
/// later calls. The callers find their keys again by label.
pub struct Pool {
    idle: Mutex<Vec<Token>>,
    returned: Condvar,
    size: usize,
    user_pin: AuthPin,
    pkcs11: Pkcs11,
    label: String,
    /// Calls hold it shared while they use a session; initialising the module again holds it
    /// alone, since C_Finalize must not meet a call in flight.
    calls: RwLock<()>,
    /// The module could not be initialised again: there are no sessions.
    lost: AtomicBool,
    /// How often the module was initialised again; each session carries the count of its
    /// opening ([`Token::generation`]).
    generation: AtomicU64,
    last_attempt: Mutex<Option<Instant>>,
}

impl Module {
    /// Opens `size` sessions on the token `label` and logs in as its user.
    ///
    /// # Errors
    ///
    /// As [`Module::open`], for any of the sessions.
    pub fn pool(&self, label: &str, user_pin: &AuthPin, size: NonZeroUsize) -> Result<Pool, Error> {
        let mut idle = Vec::with_capacity(size.get());
        for _ in 0..size.get() {
            idle.push(self.open(label, user_pin)?);
        }
        Ok(Pool {
            idle: Mutex::new(idle),
            returned: Condvar::new(),
            size: size.get(),
            user_pin: user_pin.clone(),
            pkcs11: self.pkcs11.clone(),
            label: label.to_owned(),
            calls: RwLock::new(()),
            lost: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            last_attempt: Mutex::new(None),
        })
    }
}

impl Pool {
    /// How many sessions the pool holds.
    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Runs `operation` on a free session, waiting at most `wait` for one.
    ///
    /// A session is not given back if `operation` panics; the pool then has one fewer.
    ///
    /// # Errors
    ///
    /// [`Error::Busy`] if no session became free within `wait`; [`Error::Module`] with
    /// `CKR_DEVICE_ERROR` while the module has lost its HSM and could not be initialised
    /// again; or what `operation` returns.
    pub fn with<T>(
        &self,
        wait: Duration,
        operation: impl FnOnce(&Token) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if self.lost.load(Ordering::Acquire) {
            self.initialise_again();
        }
        let (result, module_lost) = {
            let _call = self.calls.read().unwrap_or_else(PoisonError::into_inner);
            let token = self.take(wait)?;
            let result = operation(&token);
            let mut module_lost = false;
            let token = match &result {
                Err(e) if e.session_lost() || token.unsettled() => {
                    match token.reopen(&self.user_pin) {
                        Ok(reopened) => reopened,
                        Err(again) => {
                            module_lost = e.module_lost() || again.module_lost();
                            token
                        }
                    }
                }
                _ => token,
            };
            self.lock().push(token);
            self.returned.notify_one();
            (result, module_lost)
        };
        if module_lost {
            self.initialise_again();
        }
        result
    }

    fn take(&self, wait: Duration) -> Result<Token, Error> {
        let deadline = Instant::now() + wait;
        let mut idle = self.lock();
        loop {
            if self.lost.load(Ordering::Acquire) {
                return Err(away());
            }
            if let Some(token) = idle.pop() {
                return Ok(token);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Busy(wait));
            }
            idle = self
                .returned
                .wait_timeout(idle, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Finalises and initialises the module again and opens the sessions again, unless that
    /// was tried less than `REINITIALISE_INTERVAL` ago or another call has done it meanwhile.
    fn initialise_again(&self) {
        {
            let mut last = self
                .last_attempt
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if last.is_some_and(|at| at.elapsed() < REINITIALISE_INTERVAL) {
                return;
            }
            *last = Some(Instant::now());
        }
        let _alone = self.calls.write().unwrap_or_else(PoisonError::into_inner);
        let mut idle = self.lock();
        if !self.lost.load(Ordering::Acquire) && idle.first().is_some_and(|t| t.check().is_ok()) {
            return;
        }
        // C_Finalize closes every session of the module. Closing one again afterwards could
        // close a new session that was given the same handle, so the old ones are forgotten,
        // not dropped.
        for token in idle.drain(..) {
            std::mem::forget(token);
        }
        // A module that is not initialised refuses; it is initialised below either way.
        let _ = self.pkcs11.clone().finalize();
        match self.reconnect() {
            Ok(tokens) => {
                idle.extend(tokens);
                self.lost.store(false, Ordering::Release);
                self.returned.notify_all();
                crate::log::info(
                    "the module lost the HSM and is initialised again",
                    &[
                        ("token", (&self.label).into()),
                        ("sessions", self.size.into()),
                    ],
                );
            }
            Err(e) => {
                // Said once, when the HSM goes away, not with every attempt while it is away.
                if !self.lost.swap(true, Ordering::AcqRel) {
                    crate::log::warn(
                        "the module lost the HSM, which is not back yet",
                        &[
                            ("token", (&self.label).into()),
                            ("error", e.to_string().into()),
                        ],
                    );
                }
            }
        }
    }

    fn reconnect(&self) -> Result<Vec<Token>, Error> {
        initialise(&self.pkcs11)?;
        let slot = slot_of(&self.pkcs11, &self.label)?;
        let generation = self.generation.load(Ordering::Acquire) + 1;
        let tokens = (0..self.size)
            .map(|_| {
                open_on(&self.pkcs11, slot, &self.user_pin).map(|mut token| {
                    token.generation = generation;
                    token
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.generation.store(generation, Ordering::Release);
        Ok(tokens)
    }

    // The lock is held only to push or pop, which do not panic; a poisoned lock still
    // guards a whole list.
    fn lock(&self) -> MutexGuard<'_, Vec<Token>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a call meets while the module has lost its HSM and could not be initialised again.
fn away() -> Error {
    Error::Module {
        op: "reach the HSM",
        rv: Some(RvError::DeviceError),
        detail: String::new(),
    }
}
