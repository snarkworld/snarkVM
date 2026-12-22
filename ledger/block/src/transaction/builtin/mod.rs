// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkVM library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

mod vote;
pub use vote::*;

mod public_call;
pub use public_call::PublicCall;

mod bytes;
pub(crate) mod serialize;

use super::*;
use console::{
    account::{
        IdentitySignature,
        KemBinding,
        MlDsa65SigningKey,
        P521SigningKey,
        PrivateKey,
        Signature,
        TAddress,
        ZSigningKey,
    },
    types::Address,
};

const CALL_VERSION: u8 = 1;
const INTENT_DOMAIN: &[u8] = b"aleo/builtin/intent/v1";
// The finalize costs, after the ARC-5 discount, of the `credits.aleo` functions that make the same state changes.
// `snarkvm-synthesizer-process` checks them against `credits.aleo`.
// ARC-53 fixes the transfer charge for both address kinds. Storage accounts for the actual wire size.
const TRANSFER_PUBLIC_FINALIZE_COST: u64 = 1_305;
const BOND_VALIDATOR_FINALIZE_COST: u64 = 5_943;
const BOND_PUBLIC_FINALIZE_COST: u64 = 5_211;
const UNBOND_PUBLIC_FINALIZE_COST: u64 = 11_245;
const CLAIM_UNBOND_PUBLIC_FINALIZE_COST: u64 = 1_920;
const SET_VALIDATOR_STATE_FINALIZE_COST: u64 = 859;
const OPERATION_COST: u64 = 1_000;
const LEGACY_AUTH: u8 = 0;
const LEGACY_SIGNATURE_SIZE: usize = 128;

/// The authorization scheme is revealed by the signature, independently of the identity version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinScheme {
    Legacy,
    MlDsa65,
    P521,
}

impl BuiltinScheme {
    fn authorization_size(self) -> usize {
        match self {
            Self::Legacy => 1 + 32 + LEGACY_SIGNATURE_SIZE,
            Self::MlDsa65 => 1 + TAddress::SIZE_IN_BYTES + IdentitySignature::ML_DSA_SIZE,
            Self::P521 => 1 + TAddress::SIZE_IN_BYTES + IdentitySignature::P521_SIZE,
        }
    }
}

/// An account in a built-in public call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinAddress<N: Network> {
    Legacy(Address<N>),
    Transparent(TAddress),
}

/// The typed arguments to a built-in public call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuiltinAction<N: Network> {
    ProtocolVote(Box<ProtocolVote<N>>),
    Transfer { recipient: BuiltinAddress<N>, amount: u64 },
    BondValidator { withdrawal: BuiltinAddress<N>, amount: u64, commission: u8 },
    BondPublic { validator: BuiltinAddress<N>, withdrawal: BuiltinAddress<N>, amount: u64 },
    UnbondPublic { staker: BuiltinAddress<N>, amount: u64 },
    ClaimUnbondPublic { staker: BuiltinAddress<N> },
    SetValidatorState { is_open: bool },
    PublicCall { digest: Field<N>, length: u16, compute: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum BuiltinFunction {
    Transfer = 11,
    ProtocolVote = 12,
    BondValidator = 3,
    BondPublic = 4,
    UnbondPublic = 5,
    ClaimUnbondPublic = 6,
    SetValidatorState = 7,
    PublicCall = 242,
}

impl BuiltinFunction {
    const fn name(self) -> &'static str {
        match self {
            Self::Transfer => "transfer_public",
            Self::ProtocolVote => "protocol_vote",
            Self::BondValidator => "bond_validator",
            Self::BondPublic => "bond_public",
            Self::UnbondPublic => "unbond_public",
            Self::ClaimUnbondPublic => "claim_unbond_public",
            Self::SetValidatorState => "set_validator_state",
            Self::PublicCall => "public_call",
        }
    }

    const fn finalize_cost(self, public_compute: u64) -> u64 {
        match self {
            Self::Transfer => TRANSFER_PUBLIC_FINALIZE_COST,
            Self::BondValidator => BOND_VALIDATOR_FINALIZE_COST,
            Self::BondPublic => BOND_PUBLIC_FINALIZE_COST,
            Self::UnbondPublic => UNBOND_PUBLIC_FINALIZE_COST,
            Self::ClaimUnbondPublic => CLAIM_UNBOND_PUBLIC_FINALIZE_COST,
            Self::SetValidatorState => SET_VALIDATOR_STATE_FINALIZE_COST,
            Self::PublicCall | Self::ProtocolVote => public_compute,
        }
    }
}

/// The canonical unsigned intent for a built-in public call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltinBody<N: Network> {
    pub network: u16,
    pub genesis: N::BlockHash,
    pub state_root: N::StateRoot,
    pub expires_at: u32,
    pub base_fee: u64,
    pub priority_fee: u64,
    pub salt: [u8; 32],
    pub signer: BuiltinAddress<N>,
    pub action: BuiltinAction<N>,
}

impl<N: Network> BuiltinBody<N> {
    /// Quotes the higher of the two transparent fees when only the short identity is known.
    pub fn minimum_base_fee(&self) -> Result<u64> {
        match self.signer {
            BuiltinAddress::Legacy(_) => self.minimum_base_fee_for(BuiltinScheme::Legacy),
            BuiltinAddress::Transparent(_) => Ok(self
                .minimum_base_fee_for(BuiltinScheme::P521)?
                .max(self.minimum_base_fee_for(BuiltinScheme::MlDsa65)?)),
        }
    }

    /// Quotes the exact minimum for the authorization the wallet will attach.
    pub fn minimum_base_fee_for(&self, scheme: BuiltinScheme) -> Result<u64> {
        ensure!(
            matches!(self.signer, BuiltinAddress::Legacy(_)) == (scheme == BuiltinScheme::Legacy),
            "Signer and signature scheme disagree"
        );
        let finalize = self.finalize_cost()?;
        OPERATION_COST
            .checked_add(self.storage_cost(scheme)?)
            .and_then(|cost| cost.checked_add(finalize))
            .ok_or_else(|| anyhow!("Built-in fee quote overflow"))
    }

    /// Applies the execution storage penalty to the entire signed transaction.
    pub fn storage_cost(&self, scheme: BuiltinScheme) -> Result<u64> {
        // The transaction header includes two tags and a 32-byte transaction ID.
        let extra = match self.action {
            BuiltinAction::PublicCall { length, .. } => usize::from(length),
            _ => 0,
        };
        let size = u64::try_from(34 + self.to_bytes_le()?.len() + scheme.authorization_size() + extra)?;
        Ok(if size <= N::EXECUTION_STORAGE_PENALTY_THRESHOLD {
            size
        } else {
            size.checked_mul(size).ok_or_else(|| anyhow!("Built-in size overflow"))?
                / N::EXECUTION_STORAGE_FEE_SCALING_FACTOR
        })
    }

    /// Returns the finalize cost of the action, which counts toward the transaction and block spend limits.
    pub fn finalize_cost(&self) -> Result<u64> {
        let compute = match &self.action {
            BuiltinAction::PublicCall { compute, .. } => *compute,
            BuiltinAction::ProtocolVote(vote) => {
                let entry = 70_625;
                (24_820 + entry * vote.entries.len() as u64) / N::ARC_0005_COMPUTE_DISCOUNT
            }
            _ => 0,
        };
        Ok(self.function()?.finalize_cost(compute))
    }

    /// Returns the checked sum of the fees in microcredits.
    pub fn total_fee(&self) -> Result<u64> {
        let amount = self.base_fee.checked_add(self.priority_fee).ok_or_else(|| anyhow!("Built-in fee overflow"))?;
        ensure!(amount <= N::MAX_FEE, "Built-in fee exceeds the maximum limit");
        Ok(amount)
    }

    /// Returns the commitment to the unsigned intent stored in the transaction leaf.
    pub fn intent_field(&self) -> Result<Field<N>> {
        N::hash_bhp1024(&to_bits_le![INTENT_DOMAIN, self.to_bytes_le()?])
    }

    /// Returns the native function name for this action and signer.
    pub fn function_name(&self) -> Result<&'static str> {
        Ok(self.function()?.name())
    }

    fn function(&self) -> Result<BuiltinFunction> {
        use BuiltinAction::*;

        match &self.action {
            ProtocolVote(vote) => {
                vote.check_entries()?;
                Ok(BuiltinFunction::ProtocolVote)
            }
            Transfer { .. } => Ok(BuiltinFunction::Transfer),
            PublicCall { length, compute, .. } => {
                ensure!(
                    N::PUBLIC_CALL_HEIGHT.is_some()
                        && (1..=self::PublicCall::<N>::MAX_BYTES).contains(length)
                        && (1..=N::TRANSACTION_SPEND_LIMIT[1].1).contains(compute),
                    "Invalid or disabled public call"
                );
                Ok(BuiltinFunction::PublicCall)
            }
            BondValidator { .. } => Ok(BuiltinFunction::BondValidator),
            BondPublic { .. } => Ok(BuiltinFunction::BondPublic),
            UnbondPublic { .. } => Ok(BuiltinFunction::UnbondPublic),
            ClaimUnbondPublic { .. } => Ok(BuiltinFunction::ClaimUnbondPublic),
            SetValidatorState { .. } => Ok(BuiltinFunction::SetValidatorState),
        }
    }

    fn validate(&self) -> Result<()> {
        self.function()?;
        ensure!(self.network == N::ID, "Built-in network ID mismatch");
        ensure!(self.expires_at != 0, "Built-in expiry height is zero");
        self.total_fee()?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BuiltinAuthorization<N: Network> {
    Legacy(Signature<N>),
    Transparent(IdentitySignature),
}

/// A built-in public call with authorization for the action and its fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBuiltin<N: Network> {
    pub body: BuiltinBody<N>,
    authorization: BuiltinAuthorization<N>,
    public_call: Option<Box<PublicCall<N>>>,
}

impl<N: Network> SignedBuiltin<N> {
    /// Signs a public call from a legacy Aleo account.
    pub fn sign_legacy<R: Rng + CryptoRng>(body: BuiltinBody<N>, key: &PrivateKey<N>, rng: &mut R) -> Result<Self> {
        body.validate()?;
        ensure!(body.signer == BuiltinAddress::Legacy(Address::try_from(key)?), "Legacy key does not match the signer");
        let signature = Signature::sign_builtin(key, &body.to_bytes_le()?, rng)?;
        Ok(Self { body, public_call: None, authorization: BuiltinAuthorization::Legacy(signature) })
    }

    /// Signs a public call from a P-521 transparent account.
    pub fn sign_p521(body: BuiltinBody<N>, key: &P521SigningKey) -> Result<Self> {
        Self::sign_identity(body, ZSigningKey::P521(key), KemBinding::NONE)
    }

    pub fn sign_ml_dsa_65(body: BuiltinBody<N>, key: &MlDsa65SigningKey) -> Result<Self> {
        Self::sign_identity(body, ZSigningKey::MlDsa65(key), KemBinding::NONE)
    }

    /// The wallet needs only the public KEM commitment when signing.
    pub fn sign_identity(body: BuiltinBody<N>, key: ZSigningKey<'_>, kem: KemBinding) -> Result<Self> {
        body.validate()?;
        ensure!(
            body.signer == BuiltinAddress::Transparent(TAddress::from_signer(key, kem)),
            "Key does not match signer"
        );
        let signature = IdentitySignature::sign_builtin(key, kem, &body.to_bytes_le()?)?;
        Ok(Self { body, public_call: None, authorization: BuiltinAuthorization::Transparent(signature) })
    }

    pub fn scheme(&self) -> BuiltinScheme {
        match &self.authorization {
            BuiltinAuthorization::Legacy(_) => BuiltinScheme::Legacy,
            BuiltinAuthorization::Transparent(sig) if sig.is_ml_dsa_65() => BuiltinScheme::MlDsa65,
            BuiltinAuthorization::Transparent(_) => BuiltinScheme::P521,
        }
    }

    /// Verifies the intent and its authorization. Inclusion checks use the candidate ledger state.
    pub fn verify(&self) -> Result<()> {
        self.body.validate()?;
        self.check_public_call()?;
        match (&self.authorization, self.body.signer) {
            (BuiltinAuthorization::Legacy(signature), BuiltinAddress::Legacy(address)) => {
                ensure!(
                    signature.verify(&address, &Signature::builtin_message(&self.body.to_bytes_le()?)?),
                    "Invalid legacy built-in signature"
                );
                Ok(())
            }
            (BuiltinAuthorization::Transparent(sig), BuiltinAddress::Transparent(address)) => {
                sig.verify_builtin(address, &self.body.to_bytes_le()?)
            }
            _ => bail!("Built-in authorization does not match the signer kind"),
        }
    }
}
