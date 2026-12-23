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

//! The proof switch vote: the message a validator signs off chain, and the built-in action that
//! carries a set of those signatures on chain.

use super::*;
use console::program::{Identifier, Literal, Plaintext, Value};

use console::account::{ValidatorIdentity, ValidatorSignature};

/// The most `(address, signature)` entries a protocol vote carries. This is the length of the
/// committee list that `aleo_protocol_controls.aleo/submit_votes` takes.
pub const MAX_PROTOCOL_VOTE_ENTRIES: usize = 64;

/// A proof system that the software supports. Validators disable and enable each system by name
/// with a [`ProofSwitchVote`].
///
/// The state of a system's switch is `aleo_protocol_controls.aleo/freeze[k]` and `nonce[k]`, where
/// `k` is [`ProofSystem::control_key`]. Key `0u8` is the deployment freeze, so no system has it.
/// A name or a control key outside this list is an error: it has no encoding.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProofSystem {
    /// Varuna, in the protocol version that the consensus version selects. Every execution proof,
    /// fee proof, verifying key and certificate is of this system.
    Varuna,
}

impl ProofSystem {
    /// Every proof system, in the order of the control keys.
    pub const ALL: [Self; 1] = [Self::Varuna];

    /// Returns the name of the system, which a vote message carries as an identifier literal.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Varuna => "varuna",
        }
    }

    /// Returns the key of the system's switch in `freeze` and `nonce`.
    pub const fn control_key(&self) -> u8 {
        match self {
            Self::Varuna => 1,
        }
    }

    /// Returns the system with the given name.
    pub fn from_name(name: &str) -> Result<Self> {
        match Self::ALL.into_iter().find(|system| system.name() == name) {
            Some(system) => Ok(system),
            None => bail!("Unknown proof system '{name}'"),
        }
    }

    /// Returns the system with the given control key.
    pub fn from_control_key(key: u8) -> Result<Self> {
        match Self::ALL.into_iter().find(|system| system.control_key() == key) {
            Some(system) => Ok(system),
            None => bail!("Unknown proof system control key {key}"),
        }
    }
}

impl Display for ProofSystem {
    /// Writes the name of the system.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The vote message a validator signs for the proof switch of one system: a vote for one action on
/// the system's current `aleo_protocol_controls.aleo/nonce[k]`, valid in blocks with
/// `height < expires`. `k` is the system's control key.
///
/// Legacy validators sign [`ProofSwitchVote::literal`] with `snarkos account sign --message "<literal>"`,
/// which signs the fields of the literal parsed as a value. Those fields include the member names
/// and their order, so a signature counts only over exactly this form, which
/// [`ProofSwitchVote::parse`] enforces. The first member is a tag that is always `true`; it differs
/// from the tag of the deployment freeze vote, so no signature serves both controls. The fields
/// include the name of the system, so no signature serves two systems.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProofSwitchVote {
    /// The network ID.
    pub network_id: u16,
    /// The proof system the vote disables or enables.
    pub system: ProofSystem,
    /// A proof switch or deployment control action.
    pub action: u8,
    /// The system's current `nonce[k]`.
    pub nonce: u64,
    /// The vote counts in blocks with `height < expires`.
    pub expires: u32,
}

impl ProofSwitchVote {
    /// The `action` that stops the acceptance of the system's proofs.
    pub const ACTION_DISABLE: u8 = 1;
    /// The `action` that restores the acceptance of the system's proofs.
    pub const ACTION_ENABLE: u8 = 2;
    /// Freezes deployments for the ARC-48 maximum duration.
    pub const ACTION_FREEZE: u8 = 3;
    /// Clears the pending or active deployment freeze.
    pub const ACTION_THAW: u8 = 4;
    /// The members of the vote message, in order.
    pub const MEMBERS: [&'static str; 6] = ["aleo_proof_switch", "network_id", "system", "action", "nonce", "expires"];
    /// The number of fields that [`ProofSwitchVote::to_fields`] returns. Every member has a fixed size, so
    /// every vote message has this many fields.
    pub const NUM_FIELDS: usize = 5;

    /// Returns the vote as the one-line literal validators sign. The system is an identifier literal.
    pub fn literal(&self) -> String {
        let Self { network_id, system, action, nonce, expires } = self;
        format!(
            "{{ aleo_proof_switch: true, network_id: {network_id}u16, system: '{system}', action: {action}u8, nonce: {nonce}u64, expires: {expires}u32 }}"
        )
    }

    /// Parses a vote literal. See [`ProofSwitchVote::from_value`].
    pub fn parse<N: Network>(literal: &str) -> Result<Self> {
        let value = Value::<N>::from_str(literal.trim())
            .map_err(|error| anyhow!("The vote message is not an Aleo value: {error}"))?;
        Self::from_value(&value)
    }

    /// Parses a vote value. It must be a struct with exactly [`ProofSwitchVote::MEMBERS`], in order,
    /// with the tag set to `true` and the system set to the name of a [`ProofSystem`].
    pub fn from_value<N: Network>(value: &Value<N>) -> Result<Self> {
        let Value::Plaintext(Plaintext::Struct(members, _)) = value else {
            bail!("The vote message is not a struct: {value}");
        };
        ensure!(
            members.keys().map(ToString::to_string).eq(Self::MEMBERS),
            "The vote message members must be exactly {}, in that order",
            Self::MEMBERS.join(", ")
        );
        let get = |name: &str| -> Result<&Literal<N>> {
            match members.get(&Identifier::from_str(name)?) {
                Some(Plaintext::Literal(literal, _)) => Ok(literal),
                _ => bail!("The vote message member '{name}' is not a literal"),
            }
        };
        ensure!(
            matches!(get("aleo_proof_switch")?, Literal::Boolean(tag) if **tag),
            "The vote message member 'aleo_proof_switch' must be true"
        );
        let system = match get("system")? {
            Literal::Identifier(name) => {
                let name = &name.bytes()[..usize::from(name.length())];
                ProofSystem::from_name(std::str::from_utf8(name)?)?
            }
            _ => bail!("The vote message member 'system' must be an identifier literal"),
        };
        match (get("network_id")?, get("action")?, get("nonce")?, get("expires")?) {
            (Literal::U16(network_id), Literal::U8(action), Literal::U64(nonce), Literal::U32(expires)) => {
                Ok(Self { network_id: **network_id, system, action: **action, nonce: **nonce, expires: **expires })
            }
            _ => bail!("The vote message members have the wrong types"),
        }
    }

    /// Returns the fields a validator signs: the fields of the literal parsed as a value.
    pub fn to_fields<N: Network>(&self) -> Result<Vec<Field<N>>> {
        // The literal is built from typed members, so it parses.
        Value::<N>::from_str(&self.literal())?.to_fields()
    }

    /// The identity vote transcript is the function tag and the 16-byte argument, without the entry count.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut message = Vec::with_capacity(17);
        message.push(BuiltinFunction::ProtocolVote as u8);
        self.write_vote(&mut message)?;
        Ok(message)
    }

    fn write_vote<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.network_id.write_le(&mut writer)?;
        self.system.control_key().write_le(&mut writer)?;
        self.action.write_le(&mut writer)?;
        self.nonce.write_le(&mut writer)?;
        self.expires.write_le(writer)
    }

    /// Returns the mapping key for the control that this action changes.
    pub const fn control_key(&self) -> u8 {
        match self.action {
            Self::ACTION_FREEZE | Self::ACTION_THAW => 0,
            _ => self.system.control_key(),
        }
    }

    /// Checks the action and the system it addresses.
    pub fn validate(&self) -> Result<()> {
        match self.action {
            Self::ACTION_ENABLE | Self::ACTION_DISABLE => Ok(()),
            Self::ACTION_FREEZE | Self::ACTION_THAW if self.system == ProofSystem::Varuna => Ok(()),
            _ => bail!("Unknown protocol vote action {}", self.action),
        }
    }

    /// Returns `true` if the vote stops the acceptance of the system's proofs.
    pub const fn disables(&self) -> bool {
        self.action == Self::ACTION_DISABLE
    }
}

/// A vote contains legacy Schnorr signatures and self-contained identity signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolVote<N: Network> {
    /// The vote message the entries sign.
    pub vote: ProofSwitchVote,
    /// The validators' addresses and their signatures over the vote message.
    pub entries: Vec<(ValidatorIdentity<N>, ValidatorSignature<N>)>,
}

impl<N: Network> ProtocolVote<N> {
    /// Returns a protocol vote with at most [`MAX_PROTOCOL_VOTE_ENTRIES`] entries.
    pub fn new(vote: ProofSwitchVote, entries: Vec<(ValidatorIdentity<N>, ValidatorSignature<N>)>) -> Result<Self> {
        let vote = Self { vote, entries };
        vote.check_entries()?;
        Ok(vote)
    }

    /// Checks that the vote carries at most [`MAX_PROTOCOL_VOTE_ENTRIES`] entries, which is what its
    /// encoding can hold.
    pub(super) fn check_entries(&self) -> Result<()> {
        ensure!(
            self.entries.len() <= MAX_PROTOCOL_VOTE_ENTRIES,
            "A protocol vote carries at most {MAX_PROTOCOL_VOTE_ENTRIES} entries, found {}",
            self.entries.len()
        );
        for (address, signature) in &self.entries {
            match (address, signature) {
                (ValidatorIdentity::Legacy(_), ValidatorSignature::Legacy(_)) => {}
                (ValidatorIdentity::Transparent(a), ValidatorSignature::Transparent(s)) if *a == s.identity() => {}
                _ => bail!("Invalid vote signature kind or identity"),
            }
        }
        Ok(())
    }

    /// The vote struct member names separate the signed fields from other messages.
    pub fn verify_signatures(&self) -> Result<bool> {
        let fields = self.vote.to_fields::<N>()?;
        let bytes = self.vote.signing_bytes()?;
        Ok(self.entries.iter().all(|(address, sig)| match (address, sig) {
            (ValidatorIdentity::Legacy(a), ValidatorSignature::Legacy(s)) => s.verify(a, &fields),
            (ValidatorIdentity::Transparent(a), ValidatorSignature::Transparent(s)) => s.verify_vote(*a, &bytes),
            _ => false,
        }))
    }

    /// Writes the vote message and the entries. The system is written as its control key.
    pub(super) fn write_arguments<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.vote.write_vote(&mut writer)?;
        // The count fits a byte: `new` and `read_arguments` cap it at `MAX_PROTOCOL_VOTE_ENTRIES`.
        u8::try_from(self.entries.len()).map_err(error)?.write_le(&mut writer)?;
        for (address, signature) in &self.entries {
            match (address, signature) {
                (ValidatorIdentity::Legacy(a), ValidatorSignature::Legacy(sig)) => {
                    0u8.write_le(&mut writer)?;
                    a.write_le(&mut writer)?;
                    sig.write_le(&mut writer)?;
                }
                (ValidatorIdentity::Transparent(a), ValidatorSignature::Transparent(sig)) => {
                    1u8.write_le(&mut writer)?;
                    a.write_le(&mut writer)?;
                    sig.write_le(&mut writer)?;
                }
                _ => return Err(error("Mismatched vote signature kind")),
            }
        }
        Ok(())
    }

    /// Reads the vote message and the entries. A control key of no proof system is an error.
    pub(super) fn read_arguments<R: Read>(mut reader: R) -> IoResult<Self> {
        let network_id = u16::read_le(&mut reader)?;
        let system = ProofSystem::from_control_key(u8::read_le(&mut reader)?).map_err(|e| error(e.to_string()))?;
        let vote = ProofSwitchVote {
            network_id,
            system,
            action: u8::read_le(&mut reader)?,
            nonce: u64::read_le(&mut reader)?,
            expires: u32::read_le(&mut reader)?,
        };
        let count = usize::from(u8::read_le(&mut reader)?);
        if count > MAX_PROTOCOL_VOTE_ENTRIES {
            return Err(error("Too many protocol vote entries"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(match u8::read_le(&mut reader)? {
                0 => (
                    ValidatorIdentity::Legacy(Address::read_le(&mut reader)?),
                    ValidatorSignature::Legacy(Signature::read_le(&mut reader)?),
                ),
                1 => (
                    ValidatorIdentity::Transparent(TAddress::read_le(&mut reader)?),
                    ValidatorSignature::Transparent(IdentitySignature::read_le(&mut reader)?),
                ),
                _ => return Err(error("Invalid protocol vote signer kind")),
            });
        }
        Self::new(vote, entries).map_err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::{account::PrivateKey, network::MainnetV0};

    type CurrentNetwork = MainnetV0;

    /// A vote for the Varuna system on `nonce` that expires at `expires`.
    fn vote_message(action: u8, nonce: u64, expires: u32) -> ProofSwitchVote {
        ProofSwitchVote { network_id: CurrentNetwork::ID, system: ProofSystem::Varuna, action, nonce, expires }
    }

    #[test]
    fn test_proof_system_registry() {
        assert_eq!(ProofSystem::ALL, [ProofSystem::Varuna]);
        assert_eq!(ProofSystem::Varuna.name(), "varuna");
        assert_eq!(ProofSystem::Varuna.control_key(), 1);
        assert_eq!(ProofSystem::Varuna.to_string(), "varuna");
        for (index, system) in ProofSystem::ALL.into_iter().enumerate() {
            assert_eq!(ProofSystem::from_name(system.name()).unwrap(), system);
            assert_eq!(ProofSystem::from_control_key(system.control_key()).unwrap(), system);
            // Key 0 is the deployment freeze.
            assert_ne!(system.control_key(), 0);
            // The name is an identifier literal, and no two systems share a name or a key.
            let literal = format!("'{}'", system.name());
            assert_eq!(Literal::<CurrentNetwork>::from_str(&literal).unwrap().to_string(), literal);
            for other in &ProofSystem::ALL[index + 1..] {
                assert_ne!(system.name(), other.name());
                assert_ne!(system.control_key(), other.control_key());
            }
        }
        // A name or a key outside the list is an error.
        for name in ["", "Varuna", "varuna ", "'varuna'", "plonk", "1"] {
            assert!(ProofSystem::from_name(name).is_err(), "name '{name}'");
        }
        for key in [0, 2, u8::MAX] {
            assert!(ProofSystem::from_control_key(key).is_err(), "key {key}");
        }
    }

    #[test]
    fn test_proof_switch_vote_literal_parse_and_validate() {
        let vote = vote_message(ProofSwitchVote::ACTION_DISABLE, 3, 1_000);
        let literal = vote.literal();
        assert_eq!(
            literal,
            "{ aleo_proof_switch: true, network_id: 0u16, system: 'varuna', action: 1u8, nonce: 3u64, expires: 1000u32 }"
        );
        assert_eq!(ProofSwitchVote::MEMBERS.len(), 6);
        assert_eq!(ProofSwitchVote::parse::<CurrentNetwork>(&literal).unwrap(), vote);
        assert_eq!(ProofSwitchVote::parse::<CurrentNetwork>(&format!("  {literal}\n")).unwrap(), vote);
        assert!(vote.validate().is_ok());
        assert!(vote.disables());
        // The fields signed are the fields of the literal as a value.
        let fields = Value::<CurrentNetwork>::from_str(&literal).unwrap().to_fields().unwrap();
        assert_eq!(vote.to_fields::<CurrentNetwork>().unwrap(), fields);
        assert_eq!(fields.len(), 5);

        // Reordered members, a false tag, the freeze vote's tag, a missing member, an extra member or
        // a wrong type are refused.
        let reordered = literal.replace("network_id: 0u16, system: 'varuna'", "system: 'varuna', network_id: 0u16");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&reordered).is_err());
        let reordered = literal.replace("system: 'varuna', action: 1u8", "action: 1u8, system: 'varuna'");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&reordered).is_err());
        let untagged = literal.replace("aleo_proof_switch: true", "aleo_proof_switch: false");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&untagged).is_err());
        let freeze_tag = literal.replace("aleo_proof_switch", "aleo_protocol_controls");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&freeze_tag).is_err());
        let missing = literal.replace(", expires: 1000u32", "");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&missing).is_err());
        let extra = literal.replace("action: 1u8,", "action: 1u8, duration: 0u32,");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&extra).is_err());
        let wrong_type = literal.replace("nonce: 3u64", "nonce: 3u32");
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&wrong_type).is_err());
        assert!(ProofSwitchVote::parse::<CurrentNetwork>("1u8").is_err());

        // The system is the identifier literal of a known system. A message without the member, with
        // an unknown name, or with the name or the control key in another literal type is refused.
        // Each of them is an Aleo value, so it is the vote parser that refuses it.
        let refused = [
            literal.replace(" system: 'varuna',", ""),
            literal.replace("'varuna'", "'plonk'"),
            literal.replace("'varuna'", "'Varuna'"),
            literal.replace("'varuna'", "'varuna_2'"),
            literal.replace("'varuna'", "\"varuna\""),
            literal.replace("'varuna'", "1u8"),
            literal.replace("'varuna'", "true"),
            literal.replace("system:", "proof_system:"),
        ];
        for message in &refused {
            assert_ne!(*message, literal);
            assert!(Value::<CurrentNetwork>::from_str(message).is_ok(), "{message}");
            assert!(ProofSwitchVote::parse::<CurrentNetwork>(message).is_err(), "{message}");
        }

        for action in [3, 4] {
            let freeze = ProofSwitchVote { action, ..vote };
            assert!(freeze.validate().is_ok());
            assert_eq!(freeze.control_key(), 0);
        }
        for action in [0, 5, u8::MAX] {
            assert!(ProofSwitchVote { action, ..vote }.validate().is_err(), "action {action}");
        }
        let enable = ProofSwitchVote { action: ProofSwitchVote::ACTION_ENABLE, ..vote };
        assert!(enable.validate().is_ok());
        assert!(!enable.disables());
    }

    /// The signed fields cover the system. No second system exists, so the member is changed in the
    /// value: the fields change, and a signature over the vote does not verify over them.
    #[test]
    fn test_proof_switch_vote_num_fields() {
        for system in ProofSystem::ALL {
            for (action, nonce, expires) in [(0, 0, 0), (ProofSwitchVote::ACTION_ENABLE, u64::MAX, u32::MAX)] {
                for network_id in [0, u16::MAX] {
                    let vote = ProofSwitchVote { network_id, system, action, nonce, expires };
                    assert_eq!(vote.to_fields::<CurrentNetwork>().unwrap().len(), ProofSwitchVote::NUM_FIELDS);
                }
            }
        }
    }

    #[test]
    fn test_signed_fields_cover_the_system() {
        let rng = &mut TestRng::default();
        let vote = vote_message(ProofSwitchVote::ACTION_DISABLE, 0, 25_000_000);
        let value = Value::<CurrentNetwork>::from_str(&vote.literal()).unwrap();
        let Value::Plaintext(Plaintext::Struct(mut members, _)) = value.clone() else { panic!("not a struct") };
        let system = Identifier::from_str("system").unwrap();
        assert_eq!(members[&system].to_string(), "'varuna'");
        members[&system] = Plaintext::from_str("'other'").unwrap();
        let other = Value::Plaintext(Plaintext::Struct(members, Default::default()));
        assert!(ProofSwitchVote::from_value(&other).is_err());

        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        let other_fields = other.to_fields().unwrap();
        assert_eq!(fields, value.to_fields().unwrap());
        assert_ne!(fields, other_fields);
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let address = Address::try_from(&key).unwrap();
        let signature = key.sign(&fields, rng).unwrap();
        assert!(signature.verify(&address, &fields));
        assert!(!signature.verify(&address, &other_fields));
    }

    /// A legacy vote uses the same packed fields as the zero-padded raw payload.
    #[test]
    fn test_legacy_vote_byte_packing() -> Result<()> {
        let rng = &mut TestRng::fixed(31);
        let key = PrivateKey::<CurrentNetwork>::new(rng)?;
        let vote = vote_message(ProofSwitchVote::ACTION_DISABLE, 5, 25_000_000);
        let fields = vote.to_fields::<CurrentNetwork>()?;
        let mut bits = Vec::new();
        for field in &fields {
            bits.extend_from_slice(&field.to_bits_le()[..Field::<CurrentNetwork>::size_in_data_bits()]);
        }
        assert!(bits[136 * 8..].iter().all(|b| !b));
        let packed = snarkvm_utilities::bytes_from_bits_le(&bits[..136 * 8]);
        let signature = key.sign_bytes(&packed, rng)?;
        let address = Address::try_from(&key)?;
        assert!(signature.verify(&address, &fields));
        assert!(!signature.verify_bytes(&address, &vote.signing_bytes()?));
        Ok(())
    }

    /// Legacy account signing accepts the field encoding of the typed vote.
    #[test]
    fn test_account_sign_literal_verifies_over_fields() {
        let rng = &mut TestRng::default();
        let vote = vote_message(ProofSwitchVote::ACTION_DISABLE, 0, 25_000_000);
        assert_eq!(
            vote.literal(),
            "{ aleo_proof_switch: true, network_id: 0u16, system: 'varuna', action: 1u8, nonce: 0u64, expires: 25000000u32 }"
        );
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let address = Address::try_from(&key).unwrap();
        // Exactly what `snarkos account sign` does for a non-raw message.
        let fields = Value::<CurrentNetwork>::from_str(&vote.literal()).unwrap().to_fields().unwrap();
        let signature = key.sign(&fields, rng).unwrap();
        assert!(signature.verify(&address, &vote.to_fields().unwrap()));
        let other = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
        assert!(!signature.verify(&other, &vote.to_fields().unwrap()));
        let other_vote = ProofSwitchVote { nonce: 1, ..vote };
        assert!(!signature.verify(&address, &other_vote.to_fields().unwrap()));
    }
}
