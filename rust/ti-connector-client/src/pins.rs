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

//! CardService: PIN status, verification, change and unblocking. All but the status wait for
//! the user at the card terminal, so they use the long timeout.

use core::fmt;

use crate::api::gematik::conn::cardservice812::{
    ChangePin, ChangePinInput, GetPinStatus, GetPinStatusInput, UnblockPin, UnblockPinInput,
    VerifyPin, VerifyPinInput,
};
use crate::connector::Connector;
use crate::error::Error;
use crate::signatures::ComfortUserId;
use crate::soap::Transport;
use crate::types::{CardType, PinResponse, PinStatus};

/// A card PIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PinType {
    /// `PIN.CH`, the cardholder PIN of an HBA or eGK.
    Ch,
    /// `PIN.QES`, the qualified-signature PIN of an HBA.
    Qes,
    /// `PIN.SMC`, the PIN of an SMC-B.
    Smc,
}

impl PinType {
    /// Every PIN type.
    pub const ALL: [PinType; 3] = [PinType::Ch, PinType::Qes, PinType::Smc];

    /// The name the Konnektor uses, e.g. `PIN.SMC`.
    pub const fn as_str(self) -> &'static str {
        match self {
            PinType::Ch => "PIN.CH",
            PinType::Qes => "PIN.QES",
            PinType::Smc => "PIN.SMC",
        }
    }

    /// The PINs a card type has; empty for cards without user PINs (SMC-KT).
    pub fn for_card(card_type: CardType) -> &'static [PinType] {
        match card_type {
            CardType::Hba => &[PinType::Ch, PinType::Qes],
            CardType::SmcB | CardType::HsmB | CardType::SmB => &[PinType::Smc],
            CardType::Egk => &[PinType::Ch],
            _ => &[],
        }
    }

    /// The PIN to verify or change on a card of `card_type`: `named` if the card has it,
    /// the card's only PIN if none is named. A card type without known PINs takes the
    /// one named, for the Konnektor to judge.
    ///
    /// # Errors
    ///
    /// [`UnfitPin`] for a PIN the card does not have, or none named for a card with
    /// several or none.
    pub fn choose(card_type: CardType, named: Option<PinType>) -> Result<PinType, UnfitPin> {
        let allowed = PinType::for_card(card_type);
        match (named, allowed) {
            (Some(p), _) if allowed.is_empty() || allowed.contains(&p) => Ok(p),
            (None, [only]) => Ok(*only),
            (named, _) => Err(UnfitPin { card_type, named }),
        }
    }
}

/// A PIN that does not fit the card: see [`PinType::choose`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnfitPin {
    /// The card's type.
    pub card_type: CardType,
    /// The PIN named, if any.
    pub named: Option<PinType>,
}

impl fmt::Display for UnfitPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let known: Vec<String> = PinType::for_card(self.card_type)
            .iter()
            .map(ToString::to_string)
            .collect();
        let has = match known.as_slice() {
            [] => "no known PIN".to_owned(),
            known => known.join(", "),
        };
        let problem = self
            .named
            .map_or_else(|| "name one".to_owned(), |p| format!("not {p}"));
        write!(f, "{} has {has}; {problem}", self.card_type)
    }
}

impl std::error::Error for UnfitPin {}

impl fmt::Display for PinType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for PinType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        PinType::ALL
            .into_iter()
            .find(|p| p.as_str().eq_ignore_ascii_case(s))
            .ok_or_else(|| format!("unknown PIN type {s:?} (PIN.CH, PIN.QES, PIN.SMC)"))
    }
}

/// The PIN facade; see [`Connector::pins`].
#[derive(Debug)]
pub struct Pins<'a, T> {
    connector: &'a Connector<T>,
    user: Option<&'a ComfortUserId>,
}

impl<T: Transport> Connector<T> {
    /// PIN status, verification, change and unblocking (CardService).
    pub fn pins(&self) -> Pins<'_, T> {
        Pins {
            connector: self,
            user: None,
        }
    }
}

impl<'a, T: Transport> Pins<'a, T> {
    /// Calls name this session's user instead of the `.kon` file's: a card session of an
    /// HBA belongs to one user ID. `None` keeps the `.kon` file's.
    #[must_use]
    pub fn as_user(self, user: Option<&'a ComfortUserId>) -> Self {
        Self { user, ..self }
    }

    /// Whether `pin` of the card with `handle` is verified, verifiable, blocked or still
    /// a transport PIN, and the tries left.
    ///
    /// # Errors
    ///
    /// As [`Error`].
    pub async fn status(&self, handle: &str, pin: PinType) -> Result<PinStatus, Error> {
        self.connector
            .call::<GetPinStatusInput>(GetPinStatus {
                context: self.connector.context_as(self.user),
                card_handle: handle.to_owned(),
                pin_typ: pin.as_str().to_owned(),
            })
            .await
    }

    /// Asks the user to enter `pin` at the card terminal.
    ///
    /// # Errors
    ///
    /// As [`Error`]. A wrong PIN is not an error: see the response's `pin_result`.
    pub async fn verify(&self, handle: &str, pin: PinType) -> Result<PinResponse, Error> {
        self.connector
            .call::<VerifyPinInput>(VerifyPin {
                context: self.connector.context_as(self.user),
                card_handle: handle.to_owned(),
                pin_typ: pin.as_str().to_owned(),
            })
            .await
    }

    /// Asks the user to change `pin` at the card terminal.
    ///
    /// # Errors
    ///
    /// As [`Error`]. A rejected change is not an error: see the response's `pin_result`.
    pub async fn change(&self, handle: &str, pin: PinType) -> Result<PinResponse, Error> {
        self.connector
            .call::<ChangePinInput>(ChangePin {
                context: self.connector.context_as(self.user),
                card_handle: handle.to_owned(),
                pin_typ: pin.as_str().to_owned(),
            })
            .await
    }

    /// Asks the user to enter the PUK of `pin` at the card terminal, which resets the
    /// PIN's retry counter, and with `new_pin` a new PIN as well.
    ///
    /// Each attempt uses up one of the PUK's limited uses, so a caller never retries on
    /// its own.
    ///
    /// # Errors
    ///
    /// As [`Error`]. A rejected PUK is not an error: see the response's `pin_result`.
    pub async fn unblock(
        &self,
        handle: &str,
        pin: PinType,
        new_pin: bool,
    ) -> Result<PinResponse, Error> {
        self.connector
            .call::<UnblockPinInput>(UnblockPin {
                context: self.connector.context_as(self.user),
                card_handle: handle.to_owned(),
                pin_typ: pin.as_str().to_owned(),
                set_new_pin: new_pin.then_some(true),
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_with_one_pin_needs_none_named() {
        assert_eq!(PinType::choose(CardType::SmcB, None), Ok(PinType::Smc));
        assert_eq!(
            PinType::choose(CardType::Hba, Some(PinType::Qes)),
            Ok(PinType::Qes)
        );
        assert_eq!(
            PinType::choose(CardType::SmcKt, Some(PinType::Ch)),
            Ok(PinType::Ch)
        );
        let unfit = |card_type, named| PinType::choose(card_type, named).unwrap_err().to_string();
        assert_eq!(
            unfit(CardType::Hba, None),
            "HBA has PIN.CH, PIN.QES; name one"
        );
        assert_eq!(
            unfit(CardType::SmcB, Some(PinType::Ch)),
            "SMC-B has PIN.SMC; not PIN.CH"
        );
        assert_eq!(
            unfit(CardType::SmcKt, None),
            "SMC-KT has no known PIN; name one"
        );
    }
}
