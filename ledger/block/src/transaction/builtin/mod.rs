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

mod z_transfer;
pub use z_transfer::{ZInput, ZTransfer};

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
const CALL_DOMAIN: &[u8] = b"aleo/builtin/v1";
const INTENT_DOMAIN: &[u8] = b"aleo/builtin/intent/v1";
// The finalize costs, after the ARC-5 discount, of the `credits.aleo` functions that make the same state changes.
// `snarkvm-synthesizer-process` checks them against `credits.aleo`.
const TRANSFER_PUBLIC_FINALIZE_COST: u64 = 1_305;
const BOND_VALIDATOR_FINALIZE_COST: u64 = 4_702;
const BOND_PUBLIC_FINALIZE_COST: u64 = 4_102;
const UNBOND_PUBLIC_FINALIZE_COST: u64 = 9_397;
const CLAIM_UNBOND_PUBLIC_FINALIZE_COST: u64 = 1_735;
const SET_VALIDATOR_STATE_FINALIZE_COST: u64 = 714;
// The base and per-byte costs, before the ARC-5 discount, of the finalize opcodes for each signature scheme:
// `sign.verify`, `mldsa65.verify` and `ecdsa.verify.p521.sha512`.
// `snarkvm-synthesizer-process` checks them against its opcode costs.
const LEGACY_VERIFY_BASE_COST: u64 = 40_000;
const LEGACY_VERIFY_PER_BYTE_COST: u64 = 75;
const ML_DSA_65_VERIFY_BASE_COST: u64 = 115_000;
const P521_VERIFY_BASE_COST: u64 = 540_000;
const T_ADDRESS_VERIFY_PER_BYTE_COST: u64 = 30;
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
            Self::MlDsa65 => IdentitySignature::ML_DSA_SIZE,
            Self::P521 => IdentitySignature::P521_SIZE,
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinAction<N: Network> {
    Transfer { recipient: BuiltinAddress<N>, amount: u64 },
    BondValidator { withdrawal: TAddress, amount: u64, commission: u8 },
    BondPublic { validator: TAddress, withdrawal: TAddress, amount: u64 },
    UnbondPublic { staker: TAddress, amount: u64 },
    ClaimUnbondPublic { staker: TAddress },
    SetValidatorState { is_open: bool },
    BondLegacy { validator: TAddress, withdrawal: BuiltinAddress<N>, amount: u64 },
    UnbondLegacy { staker: Address<N>, amount: u64 },
    ClaimLegacy { staker: Address<N> },
    ZTransfer { digest: Field<N>, length: u16 },
}

impl<N: Network> BuiltinAction<N> {
    pub(crate) const fn is_legacy_delegation(self) -> bool {
        matches!(self, Self::BondLegacy { .. } | Self::UnbondLegacy { .. } | Self::ClaimLegacy { .. })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum BuiltinFunction {
    TransferIn = 0,
    Transfer = 1,
    TransferOut = 2,
    BondValidator = 3,
    BondPublic = 4,
    UnbondPublic = 5,
    ClaimUnbondPublic = 6,
    SetValidatorState = 7,
    BondLegacy = 8,
    UnbondLegacy = 9,
    ClaimLegacy = 10,
    ZTransfer = 11,
}

impl BuiltinFunction {
    const fn name(self) -> &'static str {
        match self {
            Self::TransferIn => "transfer_in",
            Self::Transfer => "transfer",
            Self::TransferOut => "transfer_out",
            Self::BondValidator => "bond_validator",
            Self::BondPublic => "bond_public",
            Self::UnbondPublic => "unbond_public",
            Self::ClaimUnbondPublic => "claim_unbond_public",
            Self::SetValidatorState => "set_validator_state",
            Self::BondLegacy => "bond_legacy",
            Self::UnbondLegacy => "unbond_legacy",
            Self::ClaimLegacy => "claim_legacy",
            Self::ZTransfer => "z_transfer",
        }
    }

    const fn finalize_cost(self, identities: bool) -> u64 {
        match self {
            Self::TransferIn | Self::Transfer | Self::TransferOut => {
                if identities {
                    1_596
                } else {
                    TRANSFER_PUBLIC_FINALIZE_COST
                }
            }
            Self::BondValidator => {
                if identities {
                    5_943
                } else {
                    BOND_VALIDATOR_FINALIZE_COST
                }
            }
            Self::BondPublic | Self::BondLegacy => {
                if identities {
                    5_211
                } else {
                    BOND_PUBLIC_FINALIZE_COST
                }
            }
            Self::UnbondPublic | Self::UnbondLegacy => {
                if identities {
                    11_245
                } else {
                    UNBOND_PUBLIC_FINALIZE_COST
                }
            }
            Self::ClaimUnbondPublic | Self::ClaimLegacy => {
                if identities {
                    1_920
                } else {
                    CLAIM_UNBOND_PUBLIC_FINALIZE_COST
                }
            }
            Self::SetValidatorState => {
                if identities {
                    859
                } else {
                    SET_VALIDATOR_STATE_FINALIZE_COST
                }
            }
            Self::ZTransfer => 100_000,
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
        let (storage, finalize, signature) =
            (self.storage_cost(scheme)?, self.finalize_cost()?, self.signature_cost(scheme)?);
        storage
            .checked_add(finalize)
            .and_then(|cost| cost.checked_add(signature))
            .ok_or_else(|| anyhow!("Built-in fee quote overflow"))
    }

    /// Returns the storage cost: one microcredit per byte of the complete transaction.
    ///
    /// The Z payload is bounded separately. Other actions have fixed-size fields.
    pub fn storage_cost(&self, scheme: BuiltinScheme) -> Result<u64> {
        // The transaction header includes two tags and a 32-byte transaction ID.
        let extra = match self.action {
            BuiltinAction::ZTransfer { length, .. } => usize::from(length),
            _ => 0,
        };
        Ok(u64::try_from(34 + self.to_bytes_le()?.len() + scheme.authorization_size() + extra)?)
    }

    /// Returns the finalize cost of the action, which counts toward the transaction and block spend limits.
    pub fn finalize_cost(&self) -> Result<u64> {
        Ok(self.function()?.finalize_cost(N::CREDITS_T_ACTIVATION_HEIGHT.is_some()))
    }

    /// Returns the cost of checking the signature, at the price of the finalize opcode for the same scheme.
    ///
    /// Nodes check the signature with the other transactions before finalize, so it adds nothing to the spend limits.
    pub fn signature_cost(&self, scheme: BuiltinScheme) -> Result<u64> {
        let message_size = u64::try_from(CALL_DOMAIN.len() + self.to_bytes_le()?.len())?;
        let (base_cost, per_byte_cost) = match scheme {
            BuiltinScheme::Legacy => (LEGACY_VERIFY_BASE_COST, LEGACY_VERIFY_PER_BYTE_COST),
            BuiltinScheme::MlDsa65 => (ML_DSA_65_VERIFY_BASE_COST, T_ADDRESS_VERIFY_PER_BYTE_COST),
            BuiltinScheme::P521 => (P521_VERIFY_BASE_COST, T_ADDRESS_VERIFY_PER_BYTE_COST),
        };
        Ok(per_byte_cost
            .checked_mul(message_size)
            .and_then(|cost| cost.checked_add(base_cost))
            .ok_or_else(|| anyhow!("Built-in signature cost overflow"))?
            / N::ARC_0005_COMPUTE_DISCOUNT)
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
        use BuiltinAddress::{Legacy, Transparent};

        ensure!(
            !self.action.is_legacy_delegation() || N::CREDITS_T_LEGACY_DELEGATION_HEIGHT.is_some(),
            "Legacy delegation is disabled on this network"
        );

        match (self.action, self.signer) {
            (Transfer { recipient: Transparent(_), .. }, Legacy(_)) => Ok(BuiltinFunction::TransferIn),
            (Transfer { recipient: Transparent(_), .. }, Transparent(_)) => Ok(BuiltinFunction::Transfer),
            (Transfer { recipient: Legacy(_), .. }, Transparent(_)) => Ok(BuiltinFunction::TransferOut),
            (Transfer { recipient: Legacy(_), .. }, Legacy(_)) => bail!("A built-in transfer requires a t-address"),
            (BondLegacy { .. }, Legacy(_)) => Ok(BuiltinFunction::BondLegacy),
            (BondLegacy { .. }, Transparent(_)) => bail!("Legacy delegation requires a legacy bond signer"),
            (UnbondLegacy { .. }, _) => Ok(BuiltinFunction::UnbondLegacy),
            (ClaimLegacy { .. }, _) => Ok(BuiltinFunction::ClaimLegacy),
            (ZTransfer { length, .. }, Transparent(_)) => {
                ensure!(
                    N::CREDITS_Z_ACTIVATION_HEIGHT.is_some() && (1..=8192).contains(&length),
                    "Invalid or disabled Z transfer"
                );
                Ok(BuiltinFunction::ZTransfer)
            }
            (_, Legacy(_)) => bail!("Built-in staking requires a transparent signer"),
            (BondValidator { .. }, Transparent(_)) => Ok(BuiltinFunction::BondValidator),
            (BondPublic { .. }, Transparent(_)) => Ok(BuiltinFunction::BondPublic),
            (UnbondPublic { .. }, Transparent(_)) => Ok(BuiltinFunction::UnbondPublic),
            (ClaimUnbondPublic { .. }, Transparent(_)) => Ok(BuiltinFunction::ClaimUnbondPublic),
            (SetValidatorState { .. }, Transparent(_)) => Ok(BuiltinFunction::SetValidatorState),
        }
    }

    fn validate(&self) -> Result<()> {
        self.function()?;
        ensure!(self.network == N::ID, "Built-in network ID mismatch");
        ensure!(self.expires_at != 0, "Built-in expiry height is zero");
        self.total_fee()?;
        Ok(())
    }

    fn legacy_signing_input(&self) -> Result<Vec<u8>> {
        let body = self.to_bytes_le()?;
        let mut message = Vec::with_capacity(CALL_DOMAIN.len() + body.len());
        message.extend_from_slice(CALL_DOMAIN);
        message.extend_from_slice(&body);
        Ok(message)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BuiltinAuthorization<N: Network> {
    Legacy(Signature<N>),
    Transparent(IdentitySignature),
}

/// A built-in public call with one authorization for the action and its fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBuiltin<N: Network> {
    pub body: BuiltinBody<N>,
    authorization: BuiltinAuthorization<N>,
    z_transfer: Option<Box<ZTransfer<N>>>,
}

impl<N: Network> SignedBuiltin<N> {
    /// Signs a public call from a legacy Aleo account.
    pub fn sign_legacy<R: Rng + CryptoRng>(body: BuiltinBody<N>, key: &PrivateKey<N>, rng: &mut R) -> Result<Self> {
        body.validate()?;
        ensure!(body.signer == BuiltinAddress::Legacy(Address::try_from(key)?), "Legacy key does not match the signer");
        let signature = key.sign_bytes(&body.legacy_signing_input()?, rng)?;
        Ok(Self { body, z_transfer: None, authorization: BuiltinAuthorization::Legacy(signature) })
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
        let signed = Self { body, z_transfer: None, authorization: BuiltinAuthorization::Transparent(signature) };
        signed.check_scheme()?;
        Ok(signed)
    }

    pub fn scheme(&self) -> BuiltinScheme {
        match &self.authorization {
            BuiltinAuthorization::Legacy(_) => BuiltinScheme::Legacy,
            BuiltinAuthorization::Transparent(sig) if sig.is_ml_dsa_65() => BuiltinScheme::MlDsa65,
            BuiltinAuthorization::Transparent(_) => BuiltinScheme::P521,
        }
    }

    fn check_scheme(&self) -> Result<()> {
        ensure!(
            !matches!(self.body.action, BuiltinAction::BondValidator { .. })
                || self.scheme() == BuiltinScheme::MlDsa65
                || N::CREDITS_T_STAKING_HEIGHT.is_some(),
            "Unsupported validator signing scheme"
        );
        Ok(())
    }

    /// Verifies the intent and its authorization. Inclusion checks use the candidate ledger state.
    pub fn verify(&self) -> Result<()> {
        self.body.validate()?;
        self.check_scheme()?;
        self.check_z_payload()?;
        match (&self.authorization, self.body.signer) {
            (BuiltinAuthorization::Legacy(signature), BuiltinAddress::Legacy(address)) => {
                ensure!(
                    signature.verify_bytes(&address, &self.body.legacy_signing_input()?),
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
