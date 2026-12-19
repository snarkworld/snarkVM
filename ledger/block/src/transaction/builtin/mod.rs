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

mod record;
pub use record::{AliasRecord, RecordCall};
mod bytes;
pub(crate) mod serialize;

use super::*;
use console::{
    account::{
        AliasRegistry,
        MlDsa65SigningKey,
        P521SigningKey,
        PrivateKey,
        Signature,
        TAddress,
        p521_builtin_public_key,
        sign_ml_dsa_65_builtin_call,
        sign_p521_builtin_call,
    },
    network::MerklePath,
    types::Address,
};
use snarkvm_synthesizer_snark::{AliasStatement, Proof};

const CALL_VERSION: u8 = 1;
const CALL_DOMAIN: &[u8] = b"aleo/builtin/v1";
const INTENT_DOMAIN: &[u8] = b"aleo/builtin/intent/v1";
const OPERATION_COST: u64 = 1_000;
const LEGACY_AUTH: u8 = 0;
const ML_DSA_65_AUTH: u8 = 1;
const P521_AUTH: u8 = 2;
const REGISTER_ALIAS_AUTH: u8 = 3;
const TRANSFER_ALIAS_AUTH: u8 = 4;
const PROTECT_AUTH: u8 = 5;
const PRIVATE_AUTH: u8 = 6;
const LEGACY_SIGNATURE_SIZE: usize = 128;
const ML_DSA_65_PUBLIC_KEY_SIZE: usize = 1952;
const ML_DSA_65_SIGNATURE_SIZE: usize = 3309;
const P521_PUBLIC_KEY_SIZE: usize = 67;
const P521_SIGNATURE_SIZE: usize = 132;

pub use console::program::AccountAddress as BuiltinAddress;

/// The typed arguments to a built-in call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinAction<N: Network> {
    Transfer {
        recipient: BuiltinAddress<N>,
        amount: u64,
    },
    BondValidator {
        withdrawal: TAddress,
        amount: u64,
        commission: u8,
    },
    BondPublic {
        validator: TAddress,
        withdrawal: TAddress,
        amount: u64,
    },
    UnbondPublic {
        staker: TAddress,
        amount: u64,
    },
    ClaimUnbondPublic {
        staker: TAddress,
    },
    SetValidatorState {
        is_open: bool,
    },
    BondLegacy {
        validator: TAddress,
        withdrawal: BuiltinAddress<N>,
        amount: u64,
    },
    UnbondLegacy {
        staker: Address<N>,
        amount: u64,
    },
    ClaimLegacy {
        staker: Address<N>,
    },
    RegisterAlias {
        replacement: TAddress,
    },
    ProtectRecord {
        replacement: TAddress,
        lock: Field<N>,
        seal: Field<N>,
    },
    TransferPrivateAlias {
        replacement: TAddress,
        root: Field<N>,
        seal: Field<N>,
        transition: Field<N>,
        payload: Field<N>,
    },
    TransferAlias {
        replacement: TAddress,
        root: Field<N>,
        recipient: BuiltinAddress<N>,
        amount: u64,
    },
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
    RegisterAlias = 11,
    TransferAlias = 12,
    ProtectRecord = 13,
    TransferPrivateAlias = 14,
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
            Self::RegisterAlias => "register_alias",
            Self::ProtectRecord => "protect_record",
            Self::TransferPrivateAlias => "transfer_private_alias",
            Self::TransferAlias => "transfer_alias",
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
    /// Returns the fee quote for the complete transaction under the development schedule.
    pub fn minimum_base_fee(&self) -> Result<u64> {
        // The transaction header includes two tags and a 32-byte transaction ID.
        let size = u64::try_from(34 + self.to_bytes_le()?.len() + self.authorization_size()?)?;
        let storage_cost = if size <= N::EXECUTION_STORAGE_PENALTY_THRESHOLD {
            size
        } else {
            size.checked_mul(size).ok_or_else(|| anyhow!("Built-in storage charge overflow"))?
                / N::EXECUTION_STORAGE_FEE_SCALING_FACTOR
        };
        Ok(OPERATION_COST + storage_cost)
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
            (
                RegisterAlias { replacement }
                | TransferAlias { replacement, .. }
                | ProtectRecord { replacement, .. }
                | TransferPrivateAlias { replacement, .. },
                signer,
            ) => {
                ensure!(N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some(), "Aliases are disabled on this network");
                ensure!(
                    matches!(signer, Legacy(_)) && replacement.is_ml_dsa_65(),
                    "Aliases require a legacy owner and an ML-DSA-65 key"
                );
                Ok(match self.action {
                    RegisterAlias { .. } => BuiltinFunction::RegisterAlias,
                    ProtectRecord { .. } => BuiltinFunction::ProtectRecord,
                    TransferPrivateAlias { .. } => BuiltinFunction::TransferPrivateAlias,
                    _ => BuiltinFunction::TransferAlias,
                })
            }
            (_, Legacy(_)) => bail!("Built-in staking requires a transparent signer"),
            (BondValidator { .. }, Transparent(address)) => {
                ensure!(
                    address.is_ml_dsa_65() || (N::CREDITS_T_STAKING_HEIGHT.is_some() && address.is_p521()),
                    "Unsupported validator signing scheme"
                );
                Ok(BuiltinFunction::BondValidator)
            }
            (BondPublic { .. }, Transparent(_)) => Ok(BuiltinFunction::BondPublic),
            (UnbondPublic { .. }, Transparent(_)) => Ok(BuiltinFunction::UnbondPublic),
            (ClaimUnbondPublic { .. }, Transparent(_)) => Ok(BuiltinFunction::ClaimUnbondPublic),
            (SetValidatorState { .. }, Transparent(_)) => Ok(BuiltinFunction::SetValidatorState),
        }
    }

    fn alias_statement(&self) -> Result<AliasStatement<N>> {
        let (
            BuiltinAddress::Legacy(owner),
            BuiltinAction::TransferAlias { root, replacement, .. }
            | BuiltinAction::TransferPrivateAlias { root, replacement, .. },
        ) = (self.signer, self.action)
        else {
            bail!("Expected an alias payment")
        };
        let leaf = AliasRegistry::<N>::leaf(self.genesis, owner, replacement)?
            .try_into()
            .map_err(|_| anyhow!("Invalid alias leaf size"))?;
        Ok(AliasStatement { root, leaf, intent: self.intent_field()? })
    }

    fn authorization_size(&self) -> Result<usize> {
        let ml = ML_DSA_65_PUBLIC_KEY_SIZE + ML_DSA_65_SIGNATURE_SIZE;
        match self.action {
            BuiltinAction::RegisterAlias { .. } => return Ok(1 + LEGACY_SIGNATURE_SIZE + ml),
            BuiltinAction::TransferPrivateAlias { .. } => {
                return Ok(1 + ml + 2 * AliasStatement::<N>::proof_size()? + record::RECORD_WIRE_SIZE);
            }
            BuiltinAction::TransferAlias { .. } | BuiltinAction::ProtectRecord { .. } => {
                return Ok(1 + ml + AliasStatement::<N>::proof_size()?);
            }
            _ => (),
        }
        Ok(1 + match self.signer {
            BuiltinAddress::Legacy(_) => 32 + LEGACY_SIGNATURE_SIZE,
            BuiltinAddress::Transparent(address) if address.as_bytes()[0] == ML_DSA_65_AUTH => {
                ML_DSA_65_PUBLIC_KEY_SIZE + ML_DSA_65_SIGNATURE_SIZE
            }
            BuiltinAddress::Transparent(_) => P521_PUBLIC_KEY_SIZE + P521_SIGNATURE_SIZE,
        })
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
struct MlDsa65Authorization {
    public_key: [u8; ML_DSA_65_PUBLIC_KEY_SIZE],
    signature: [u8; ML_DSA_65_SIGNATURE_SIZE],
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BuiltinAuthorization<N: Network> {
    Legacy(Signature<N>),
    RegisterAlias(Signature<N>, Box<MlDsa65Authorization>),
    ProtectRecord(Box<MlDsa65Authorization>, Box<Proof<N>>),
    TransferPrivateAlias(Box<MlDsa65Authorization>, Box<Proof<N>>, Box<Proof<N>>, Box<Transition<N>>),
    TransferAlias(Box<MlDsa65Authorization>, Box<Proof<N>>),
    MlDsa65(Box<MlDsa65Authorization>),
    P521 { public_key: [u8; P521_PUBLIC_KEY_SIZE], signature: [u8; P521_SIGNATURE_SIZE] },
}

/// A built-in call with one authorization for the action and its fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBuiltin<N: Network> {
    pub body: BuiltinBody<N>,
    authorization: BuiltinAuthorization<N>,
}

impl<N: Network> SignedBuiltin<N> {
    fn sign_alias(
        body: &BuiltinBody<N>,
        key: &MlDsa65SigningKey,
        replacement: TAddress,
    ) -> Result<Box<MlDsa65Authorization>> {
        body.validate()?;
        let public_key = key.public_key();
        ensure!(TAddress::from_ml_dsa_65_public_key(&public_key)? == replacement, "Incorrect alias signing key");
        let signature = sign_ml_dsa_65_builtin_call(key, &body.to_bytes_le()?)?;
        Ok(Box::new(MlDsa65Authorization { public_key, signature }))
    }

    /// Authorizes one immutable association with both the existing and replacement keys.
    pub fn register_alias<R: Rng + CryptoRng>(
        body: BuiltinBody<N>,
        old: &PrivateKey<N>,
        new: &MlDsa65SigningKey,
        rng: &mut R,
    ) -> Result<Self> {
        let BuiltinAction::RegisterAlias { replacement } = body.action else { bail!("Expected alias registration") };
        ensure!(body.signer == BuiltinAddress::Legacy(Address::try_from(old)?), "Incorrect alias owner");
        let auth = Self::sign_alias(&body, new, replacement)?;
        let signature = old.sign_bytes(&body.legacy_signing_input()?, rng)?;
        Ok(Self { body, authorization: BuiltinAuthorization::RegisterAlias(signature, auth) })
    }

    /// Authorizes a payment from the registered owner using only the replacement secret and a Merkle path.
    pub fn transfer_alias<R: Rng + CryptoRng>(
        body: BuiltinBody<N>,
        key: &MlDsa65SigningKey,
        path: &MerklePath<N, 32>,
        rng: &mut R,
    ) -> Result<Self> {
        let BuiltinAction::TransferAlias { replacement, .. } = body.action else { bail!("Expected alias payment") };
        let auth = Self::sign_alias(&body, key, replacement)?;
        let proof = body.alias_statement()?.prove(path, rng)?;
        Ok(Self { body, authorization: BuiltinAuthorization::TransferAlias(auth, Box::new(proof)) })
    }

    /// Signs a public call from a legacy Aleo account.
    pub fn sign_legacy<R: Rng + CryptoRng>(body: BuiltinBody<N>, key: &PrivateKey<N>, rng: &mut R) -> Result<Self> {
        body.validate()?;
        ensure!(
            !matches!(
                body.action,
                BuiltinAction::ProtectRecord { .. }
                    | BuiltinAction::TransferPrivateAlias { .. }
                    | BuiltinAction::RegisterAlias { .. }
                    | BuiltinAction::TransferAlias { .. }
            ),
            "Alias requires ML-DSA-65 authorization"
        );
        ensure!(body.signer == BuiltinAddress::Legacy(Address::try_from(key)?), "Legacy key does not match the signer");
        let signature = key.sign_bytes(&body.legacy_signing_input()?, rng)?;
        Ok(Self { body, authorization: BuiltinAuthorization::Legacy(signature) })
    }

    /// Signs a public call from a P-521 transparent account.
    pub fn sign_p521(body: BuiltinBody<N>, key: &P521SigningKey) -> Result<Self> {
        body.validate()?;
        let public_key = p521_builtin_public_key(key);
        ensure!(
            body.signer == BuiltinAddress::Transparent(TAddress::from_p521_public_key(&public_key)?),
            "P-521 key does not match the signer"
        );
        let signature = sign_p521_builtin_call(key, &body.to_bytes_le()?)?;
        Ok(Self { body, authorization: BuiltinAuthorization::P521 { public_key, signature } })
    }

    /// Signs a public call from an ML-DSA-65 transparent account.
    pub fn sign_ml_dsa_65(body: BuiltinBody<N>, key: &MlDsa65SigningKey) -> Result<Self> {
        body.validate()?;
        let public_key = key.public_key();
        ensure!(
            body.signer == BuiltinAddress::Transparent(TAddress::from_ml_dsa_65_public_key(&public_key)?),
            "ML-DSA-65 key does not match the signer"
        );
        let signature = sign_ml_dsa_65_builtin_call(key, &body.to_bytes_le()?)?;
        Ok(Self {
            body,
            authorization: BuiltinAuthorization::MlDsa65(Box::new(MlDsa65Authorization { public_key, signature })),
        })
    }

    /// Verifies the intent and its authorization. Inclusion checks use the candidate ledger state.
    pub fn verify(&self) -> Result<()> {
        self.body.validate()?;
        match (self.body.action, &self.authorization) {
            (BuiltinAction::ProtectRecord { .. } | BuiltinAction::TransferPrivateAlias { .. }, _) => {
                return self.verify_record();
            }
            (BuiltinAction::RegisterAlias { replacement }, BuiltinAuthorization::RegisterAlias(signature, auth)) => {
                let BuiltinAddress::Legacy(owner) = self.body.signer else { bail!("Expected legacy owner") };
                ensure!(
                    signature.verify_bytes(&owner, &self.body.legacy_signing_input()?),
                    "Invalid alias owner signature"
                );
                return replacement.verify_ml_dsa_65_builtin_call(
                    &auth.public_key,
                    &self.body.to_bytes_le()?,
                    &auth.signature,
                );
            }
            (BuiltinAction::TransferAlias { replacement, .. }, BuiltinAuthorization::TransferAlias(auth, proof)) => {
                replacement.verify_ml_dsa_65_builtin_call(
                    &auth.public_key,
                    &self.body.to_bytes_le()?,
                    &auth.signature,
                )?;
                return self.body.alias_statement()?.verify(proof);
            }
            (BuiltinAction::RegisterAlias { .. } | BuiltinAction::TransferAlias { .. }, _) => {
                bail!("Incorrect alias authorization")
            }
            _ => (),
        }
        match (&self.authorization, self.body.signer) {
            (BuiltinAuthorization::Legacy(signature), BuiltinAddress::Legacy(address)) => {
                ensure!(
                    signature.verify_bytes(&address, &self.body.legacy_signing_input()?),
                    "Invalid legacy built-in signature"
                );
                Ok(())
            }
            (BuiltinAuthorization::MlDsa65(auth), BuiltinAddress::Transparent(address)) => {
                address.verify_ml_dsa_65_builtin_call(&auth.public_key, &self.body.to_bytes_le()?, &auth.signature)
            }
            (BuiltinAuthorization::P521 { public_key, signature }, BuiltinAddress::Transparent(address)) => {
                address.verify_p521_builtin_call(public_key, &self.body.to_bytes_le()?, signature)
            }
            _ => bail!("Built-in authorization does not match the signer kind"),
        }
    }
}
