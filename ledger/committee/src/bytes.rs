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

use super::*;

impl<N: Network> Committee<N> {
    /// Writes each registered origin with its index in the ordered member map.
    pub(super) fn write_origins<W: Write>(
        members: &IndexMap<Address<N>, (u64, bool, u8)>,
        t_members: &IndexMap<Address<N>, TAddress>,
        mut writer: W,
    ) -> IoResult<()> {
        u16::try_from(t_members.len()).map_err(error)?.write_le(&mut writer)?;
        for (alias, address) in t_members {
            let index = members.get_index_of(alias).ok_or_else(|| error("Missing transparent member"))?;
            u16::try_from(index).map_err(error)?.write_le(&mut writer)?;
            address.write_le(&mut writer)?;
        }
        Ok(())
    }
}

impl<N: Network> FromBytes for Committee<N> {
    /// Reads the committee from the buffer.
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 && !(version == 2 && N::CREDITS_T_STAKING_HEIGHT.is_some()) {
            return Err(error("Invalid committee version"));
        }

        // Read the committee ID.
        let id = Field::read_le(&mut reader)?;
        // Read the starting round.
        let starting_round = u64::read_le(&mut reader)?;
        // Read the number of members.
        let num_members = u16::read_le(&mut reader)?;
        // Ensure the number of members is within the allowed limit.
        if num_members > Self::max_committee_size() {
            return Err(error(format!(
                "Committee cannot exceed {} members, found {num_members}",
                Self::max_committee_size(),
            )));
        }

        // Calculate the number of bytes per member. Each member is a (address, stake, is_open, commission) tuple.
        let member_byte_size = Address::<N>::size_in_bytes() + 8 + 1 + 1;
        // Read the member bytes.
        let mut member_bytes = vec![0u8; num_members as usize * member_byte_size];
        reader.read_exact(&mut member_bytes)?;
        // Read the members.
        let members = cfg_chunks!(member_bytes, member_byte_size)
            .map(|mut bytes| {
                // Read the address.
                let member = Address::<N>::read_le(&mut bytes)?;
                // Read the stake.
                let stake = u64::read_le(&mut bytes)?;
                // Read the is_open flag.
                let is_open = bool::read_le(&mut bytes)?;
                // Read the commission.
                let commission = u8::read_le(&mut bytes)?;
                // Insert the member and (stake, is_open).
                Ok((member, (stake, is_open, commission)))
            })
            .collect::<Result<IndexMap<_, _>, std::io::Error>>()?;

        // Read the total stake.
        let total_stake = u64::read_le(&mut reader)?;
        // Construct the committee.
        let mut t_members = IndexMap::new();
        if version == 2 {
            let count = u16::read_le(&mut reader)?;
            if count == 0 || count > num_members || members.len() != usize::from(num_members) {
                return Err(error("Invalid mixed committee member count"));
            }
            let mut previous = None;
            for _ in 0..count {
                let index = u16::read_le(&mut reader)?;
                if previous.is_some_and(|prior| index <= prior) {
                    return Err(error("Unordered mixed committee origins"));
                }
                let (alias, _) = members.get_index(usize::from(index)).ok_or_else(|| error("Invalid member index"))?;
                t_members.insert(*alias, TAddress::read_le(&mut reader)?);
                previous = Some(index);
            }
        }
        let committee =
            Self::new_with_t_members(starting_round, members, t_members).map_err(|e| error(e.to_string()))?;
        // Ensure the committee ID matches.
        if committee.id() != id {
            return Err(error("Invalid committee ID during deserialization"));
        }
        // Ensure the total stake matches.
        match committee.total_stake() == total_stake {
            true => Ok(committee),
            false => Err(error("Invalid total stake in committee during deserialization")),
        }
    }
}

impl<N: Network> ToBytes for Committee<N> {
    /// Writes the committee to the buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        let version = if self.t_members.is_empty() { 1u8 } else { 2 };
        version.write_le(&mut writer)?;
        // Write the committee ID.
        self.id().write_le(&mut writer)?;
        // Write the starting round.
        self.starting_round.write_le(&mut writer)?;
        // Write the number of members.
        u16::try_from(self.members.len()).map_err(|e| error(e.to_string()))?.write_le(&mut writer)?;
        // Write the members.
        for (address, (stake, is_open, commission)) in &self.members {
            // Write the address.
            address.write_le(&mut writer)?;
            // Write the stake.
            stake.write_le(&mut writer)?;
            // Write the is_open flag.
            is_open.write_le(&mut writer)?;
            // Write the commission.
            commission.write_le(&mut writer)?;
        }
        // Write the total stake.
        self.total_stake.write_le(&mut writer)?;
        if !self.t_members.is_empty() {
            Self::write_origins(&self.members, &self.t_members, &mut writer)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transparent_committee_history() -> Result<()> {
        use console::{
            account::{MlDsa65SigningKey, P521SigningKey, ValidatorIdentity, p521_builtin_public_key},
            network::TestnetV0,
        };
        let t = TAddress::from_ml_dsa_65_public_key(&MlDsa65SigningKey::from_seed(&[42; 32]).public_key())?;
        let alias = Committee::<TestnetV0>::t_member_alias(&t)?;
        let mut scalar = [0; 66];
        scalar[65] = 3;
        let p521 = P521SigningKey::from_slice(&scalar)?;
        let p521 = TAddress::from_p521_public_key(&p521_builtin_public_key(&p521))?;
        let p521_alias = ValidatorIdentity::<TestnetV0>::Transparent(p521).committee_address()?;
        assert_eq!(p521_alias, Committee::<TestnetV0>::t_member_alias(&p521)?);
        let mut members = IndexMap::new();
        let rng = &mut TestRng::fixed(717);
        for _ in 0..4 {
            members.insert(Address::<TestnetV0>::new(rng.random()), (MIN_VALIDATOR_STAKE, true, 0));
        }
        members.insert(alias, (MIN_VALIDATOR_STAKE, false, 0));
        members.insert(p521_alias, (MIN_VALIDATOR_STAKE, true, 1));
        let legacy = Committee::new(2, members.clone())?;
        let typed = Committee::new_with_t_members(2, members.clone(), IndexMap::from([(alias, t), (p521_alias, p521)]));
        assert_eq!(legacy.to_bytes_le()?[0], 1);
        if TestnetV0::CREDITS_T_STAKING_HEIGHT.is_none() {
            assert!(typed.is_err());
            return Ok(());
        }
        let typed = typed?;
        assert_ne!(typed.id(), legacy.id());
        assert_eq!(typed.to_id()?, typed.id());
        assert!(typed.is_committee_member(alias));
        assert!(!typed.is_legacy_signer(alias));
        assert!(typed.contains_validator_identity(&ValidatorIdentity::Transparent(t))?);
        assert!(typed.contains_validator_identity(&ValidatorIdentity::Transparent(p521))?);
        assert!(!typed.contains_validator_identity(&ValidatorIdentity::Legacy(alias))?);
        assert!(!typed.contains_validator_identity(&ValidatorIdentity::Legacy(p521_alias))?);
        assert!(legacy.contains_validator_identity(&ValidatorIdentity::Legacy(p521_alias))?);
        assert!(!legacy.contains_validator_identity(&ValidatorIdentity::Transparent(p521))?);
        let bytes = typed.to_bytes_le()?;
        assert_eq!(bytes[0], 2);
        assert_eq!(typed, Committee::read_le(&bytes[..])?);
        assert_eq!(typed, serde_json::from_str(&serde_json::to_string(&typed)?)?);
        let mut malformed = bytes;
        let last = malformed.len() - 1;
        malformed[last] ^= 1;
        assert!(Committee::<TestnetV0>::read_le(&malformed[..]).is_err());
        let different_key = Address::<TestnetV0>::new(rng.random());
        assert!(Committee::new_with_t_members(2, members.clone(), IndexMap::from([(alias, p521)])).is_err());
        assert!(Committee::new_with_t_members(2, members, IndexMap::from([(different_key, t)])).is_err());
        Ok(())
    }

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_committees(rng) {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(expected, Committee::read_le(&expected_bytes[..]).unwrap());
        }
    }
}
