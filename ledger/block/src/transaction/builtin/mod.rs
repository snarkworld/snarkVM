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
        ProoflessDomain,
        Signature,
        TAddress,
        ZSigningKey,
    },
    program::{Identifier, Literal, Plaintext, ProgramID},
    types::{Address, Boolean, U8, U64},
};

/// The first version that admits the six public credits functions.
pub const PROOFLESS_EXECUTION_CONSENSUS_VERSION: ConsensusVersion = ConsensusVersion::V25;

const CALL_VERSION: u8 = 1;
const PROTOCOL_VOTE_TAG: u8 = 12;
// V25 compute charges match the credits finalize costs. Storage accounts for the signed wire size.
const TRANSFER_PUBLIC_FINALIZE_COST: u64 = 1_596;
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

/// An account in a proof-less transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinAddress<N: Network> {
    Legacy(Address<N>),
    Transparent(TAddress),
}

/// The payload of a signed intent determines both its transaction variant and signing domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntentAction<N: Network> {
    ProtocolVote(Box<ProtocolVote<N>>),
    Call(ProoflessCall<N>),
}

/// A public program call. Admission checks the edition and evaluates the inputs against the program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProoflessCall<N: Network> {
    pub program_id: ProgramID<N>,
    pub edition: u16,
    pub function_name: Identifier<N>,
    pub inputs: Vec<Plaintext<N>>,
}

impl<N: Network> ProoflessCall<N> {
    pub fn new(
        program_id: ProgramID<N>,
        edition: u16,
        function_name: Identifier<N>,
        inputs: Vec<Plaintext<N>>,
    ) -> Result<Self> {
        ensure!(inputs.len() <= N::MAX_INPUTS, "Too many proof-less inputs");
        Ok(Self { program_id, edition, function_name, inputs })
    }

    pub fn function(&self) -> Result<ProoflessFunction> {
        ensure!(self.program_id == ProgramID::credits(), "Program is not enabled for proof-less execution");
        ProoflessFunction::ALL
            .into_iter()
            .find(|f| f.name() == self.function_name.to_string())
            .ok_or_else(|| anyhow!("Function is not enabled for proof-less execution"))
    }
}

impl<N: Network> BuiltinAddress<N> {
    pub fn plaintext(self) -> Plaintext<N> {
        match self {
            Self::Legacy(a) => Plaintext::from(Literal::Address(a)),
            Self::Transparent(a) => Plaintext::from(Literal::Transparent(a)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProoflessFunction {
    TransferPublic,
    BondValidator,
    BondPublic,
    UnbondPublic,
    ClaimUnbondPublic,
    SetValidatorState,
}

impl ProoflessFunction {
    pub const ALL: [Self; 6] = [
        Self::TransferPublic,
        Self::BondValidator,
        Self::BondPublic,
        Self::UnbondPublic,
        Self::ClaimUnbondPublic,
        Self::SetValidatorState,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::TransferPublic => "transfer_public",
            Self::BondValidator => "bond_validator",
            Self::BondPublic => "bond_public",
            Self::UnbondPublic => "unbond_public",
            Self::ClaimUnbondPublic => "claim_unbond_public",
            Self::SetValidatorState => "set_validator_state",
        }
    }

    pub const fn compute_charge(self) -> u64 {
        match self {
            Self::TransferPublic => TRANSFER_PUBLIC_FINALIZE_COST,
            Self::BondValidator => BOND_VALIDATOR_FINALIZE_COST,
            Self::BondPublic => BOND_PUBLIC_FINALIZE_COST,
            Self::UnbondPublic => UNBOND_PUBLIC_FINALIZE_COST,
            Self::ClaimUnbondPublic => CLAIM_UNBOND_PUBLIC_FINALIZE_COST,
            Self::SetValidatorState => SET_VALIDATOR_STATE_FINALIZE_COST,
        }
    }
}

impl<N: Network> IntentAction<N> {
    fn credits(function: ProoflessFunction, inputs: Vec<Plaintext<N>>) -> Self {
        let function_name =
            Identifier::from_str(function.name()).expect("The six credits function names are valid identifiers");
        Self::Call(ProoflessCall { program_id: ProgramID::credits(), edition: 0, function_name, inputs })
    }

    pub fn transfer_public(recipient: BuiltinAddress<N>, amount: u64) -> Self {
        Self::credits(ProoflessFunction::TransferPublic, vec![
            recipient.plaintext(),
            Plaintext::from(Literal::U64(U64::new(amount))),
        ])
    }

    pub fn bond_validator(withdrawal: BuiltinAddress<N>, amount: u64, commission: u8) -> Self {
        Self::credits(ProoflessFunction::BondValidator, vec![
            withdrawal.plaintext(),
            Plaintext::from(Literal::U64(U64::new(amount))),
            Plaintext::from(Literal::U8(U8::new(commission))),
        ])
    }

    pub fn bond_public(validator: BuiltinAddress<N>, withdrawal: BuiltinAddress<N>, amount: u64) -> Self {
        Self::credits(ProoflessFunction::BondPublic, vec![
            validator.plaintext(),
            withdrawal.plaintext(),
            Plaintext::from(Literal::U64(U64::new(amount))),
        ])
    }

    pub fn unbond_public(staker: BuiltinAddress<N>, amount: u64) -> Self {
        Self::credits(ProoflessFunction::UnbondPublic, vec![
            staker.plaintext(),
            Plaintext::from(Literal::U64(U64::new(amount))),
        ])
    }

    pub fn claim_unbond_public(staker: BuiltinAddress<N>) -> Self {
        Self::credits(ProoflessFunction::ClaimUnbondPublic, vec![staker.plaintext()])
    }

    pub fn set_validator_state(is_open: bool) -> Self {
        Self::credits(ProoflessFunction::SetValidatorState, vec![Plaintext::from(Literal::Boolean(Boolean::new(
            is_open,
        )))])
    }
}

/// The canonical unsigned intent for a proof-less transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentBody<N: Network> {
    pub network: u16,
    pub genesis: N::BlockHash,
    pub state_root: N::StateRoot,
    pub expires_at: u32,
    pub base_fee: u64,
    pub priority_fee: u64,
    pub salt: [u8; 32],
    pub signer: BuiltinAddress<N>,
    pub action: IntentAction<N>,
}

impl<N: Network> IntentBody<N> {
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
            .ok_or_else(|| anyhow!("Signed intent fee quote overflow"))
    }

    /// Applies the execution storage penalty to the entire signed transaction.
    pub fn storage_cost(&self, scheme: BuiltinScheme) -> Result<u64> {
        // The transaction header includes two tags and a 32-byte transaction ID.
        let size = u64::try_from(34 + self.to_bytes_le()?.len() + scheme.authorization_size())?;
        Ok(if size <= N::EXECUTION_STORAGE_PENALTY_THRESHOLD {
            size
        } else {
            size.checked_mul(size).ok_or_else(|| anyhow!("Signed intent size overflow"))?
                / N::EXECUTION_STORAGE_FEE_SCALING_FACTOR
        })
    }

    /// Returns the finalize cost of the action, which counts toward the transaction and block spend limits.
    pub fn finalize_cost(&self) -> Result<u64> {
        Ok(match &self.action {
            IntentAction::ProtocolVote(vote) => {
                use console::account::ValidatorSignature;
                vote.check_entries()?;
                let verification: u64 = vote
                    .entries
                    .iter()
                    .map(|(_, signature)| match signature {
                        ValidatorSignature::Legacy(_) => 67_490,
                        ValidatorSignature::Transparent(signature) if signature.is_ml_dsa_65() => 115_000,
                        ValidatorSignature::Transparent(_) => 540_000,
                    })
                    .sum();
                (24_820 + verification) / N::ARC_0005_COMPUTE_DISCOUNT
            }
            IntentAction::Call(call) => call.function()?.compute_charge(),
        })
    }

    /// Returns the checked sum of the fees in microcredits.
    pub fn total_fee(&self) -> Result<u64> {
        let amount =
            self.base_fee.checked_add(self.priority_fee).ok_or_else(|| anyhow!("Signed intent fee overflow"))?;
        ensure!(amount <= N::MAX_FEE, "Signed intent fee exceeds the maximum limit");
        Ok(amount)
    }

    /// Returns the commitment to the unsigned intent stored in the transaction leaf.
    pub fn intent_field(&self) -> Result<Field<N>> {
        let domain: &[u8] = match self.domain() {
            ProoflessDomain::Builtin => b"aleo/builtin/intent/v1",
            ProoflessDomain::Execution => b"aleo/proofless/intent/v1",
        };
        N::hash_bhp1024(&to_bits_le![domain, self.to_bytes_le()?])
    }

    pub const fn domain(&self) -> ProoflessDomain {
        match self.action {
            IntentAction::ProtocolVote(_) => ProoflessDomain::Builtin,
            IntentAction::Call(_) => ProoflessDomain::Execution,
        }
    }

    pub fn function_name(&self) -> Result<&'static str> {
        match &self.action {
            IntentAction::ProtocolVote(vote) => {
                vote.check_entries()?;
                Ok("protocol_vote")
            }
            IntentAction::Call(call) => Ok(call.function()?.name()),
        }
    }

    fn validate(&self) -> Result<()> {
        self.function_name()?;
        ensure!(self.network == N::ID, "Signed intent network ID mismatch");
        ensure!(self.expires_at != 0, "Signed intent expiry height is zero");
        self.total_fee()?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum IntentAuthorization<N: Network> {
    Legacy(Signature<N>),
    Transparent(IdentitySignature),
}

/// A proof-less transaction with authorization for the action and its fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedIntent<N: Network> {
    pub body: IntentBody<N>,
    authorization: IntentAuthorization<N>,
}

impl<N: Network> SignedIntent<N> {
    /// Signs a public call from a legacy Aleo account.
    pub fn sign_legacy<R: Rng + CryptoRng>(body: IntentBody<N>, key: &PrivateKey<N>, rng: &mut R) -> Result<Self> {
        body.validate()?;
        ensure!(body.signer == BuiltinAddress::Legacy(Address::try_from(key)?), "Legacy key does not match the signer");
        let signature = Signature::sign_proofless(key, body.domain(), &body.to_bytes_le()?, rng)?;
        Ok(Self { body, authorization: IntentAuthorization::Legacy(signature) })
    }

    /// Signs a public call from a P-521 transparent account.
    pub fn sign_p521(body: IntentBody<N>, key: &P521SigningKey) -> Result<Self> {
        Self::sign_p521_with_binding(body, key, KemBinding::NONE)
    }

    /// Signs for the identity selected by the key and receiving commitment.
    pub fn sign_p521_with_binding(body: IntentBody<N>, key: &P521SigningKey, binding: KemBinding) -> Result<Self> {
        Self::sign_identity(body, ZSigningKey::P521(key), binding)
    }

    pub fn sign_ml_dsa_65(body: IntentBody<N>, key: &MlDsa65SigningKey) -> Result<Self> {
        Self::sign_ml_dsa_65_with_binding(body, key, KemBinding::NONE)
    }

    /// Signs for the identity selected by the key and receiving commitment.
    pub fn sign_ml_dsa_65_with_binding(
        body: IntentBody<N>,
        key: &MlDsa65SigningKey,
        binding: KemBinding,
    ) -> Result<Self> {
        Self::sign_identity(body, ZSigningKey::MlDsa65(key), binding)
    }

    /// The wallet needs only the public KEM commitment when signing.
    pub fn sign_identity(body: IntentBody<N>, key: ZSigningKey<'_>, kem: KemBinding) -> Result<Self> {
        body.validate()?;
        ensure!(
            body.signer == BuiltinAddress::Transparent(TAddress::from_signer(key, kem)),
            "Key does not match signer"
        );
        let bytes = body.to_bytes_le()?;
        let signature = match body.domain() {
            ProoflessDomain::Builtin => IdentitySignature::sign_builtin(key, kem, &bytes)?,
            ProoflessDomain::Execution => IdentitySignature::sign_proofless_execution(key, kem, &bytes)?,
        };
        Ok(Self { body, authorization: IntentAuthorization::Transparent(signature) })
    }

    pub fn scheme(&self) -> BuiltinScheme {
        match &self.authorization {
            IntentAuthorization::Legacy(_) => BuiltinScheme::Legacy,
            IntentAuthorization::Transparent(sig) if sig.is_ml_dsa_65() => BuiltinScheme::MlDsa65,
            IntentAuthorization::Transparent(_) => BuiltinScheme::P521,
        }
    }

    /// Verifies the intent and its authorization. Inclusion checks use the candidate ledger state.
    pub fn verify(&self) -> Result<()> {
        self.body.validate()?;
        match (&self.authorization, self.body.signer) {
            (IntentAuthorization::Legacy(signature), BuiltinAddress::Legacy(address)) => {
                ensure!(
                    match self.body.domain() {
                        ProoflessDomain::Builtin => signature.verify_builtin(&address, &self.body.to_bytes_le()?)?,
                        ProoflessDomain::Execution => signature.verify(
                            &address,
                            &Signature::<N>::proofless_message(ProoflessDomain::Execution, &self.body.to_bytes_le()?)?
                        ),
                    },
                    "Invalid legacy intent signature"
                );
                Ok(())
            }
            (IntentAuthorization::Transparent(sig), BuiltinAddress::Transparent(address)) => match self.body.domain() {
                ProoflessDomain::Builtin => sig.verify_builtin(address, &self.body.to_bytes_le()?),
                ProoflessDomain::Execution => sig.verify_proofless_execution(address, &self.body.to_bytes_le()?),
            },
            _ => bail!("Signed intent authorization does not match the signer kind"),
        }
    }
}
