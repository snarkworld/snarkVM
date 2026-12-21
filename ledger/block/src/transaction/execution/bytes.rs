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

impl<N: Network> AccountExecution<N> {
    pub(super) fn write_header<W: Write>(&self, mut w: W) -> IoResult<()> {
        self.genesis.write_le(&mut w)?;
        self.root.write_le(&mut w)?;
        self.owner.write_le(&mut w)?;
        self.edition.write_le(&mut w)?;
        self.checksum.write_le(&mut w)?;
        self.public_key.write_le(&mut w)?;
        self.sharing.write_le(&mut w)?;
        u8::try_from(self.historical.len()).map_err(|_| error("Too many record inputs"))?.write_le(&mut w)?;
        for slot in &self.historical {
            match slot {
                Some((seal, proof)) => {
                    seal.write_le(&mut w)?;
                    proof.write_le(&mut w)?;
                }
                None => Field::<N>::zero().write_le(&mut w)?,
            }
        }
        u8::try_from(self.deliveries.len()).map_err(|_| error("Too many encapsulations"))?.write_le(&mut w)?;
        for kem in &self.deliveries {
            kem.write_le(&mut w)?;
        }
        Ok(())
    }
}

impl<N: Network> ToBytes for AccountExecution<N> {
    fn write_le<W: Write>(&self, mut w: W) -> IoResult<()> {
        self.write_header(&mut w)?;
        self.signature.write_le(w)
    }
}

impl<N: Network> FromBytes for AccountExecution<N> {
    fn read_le<R: Read>(mut r: R) -> IoResult<Self> {
        if N::CREDITS_ALIAS_FREEZE_HEIGHT.is_none() {
            return Err(error("Account executions disabled"));
        }
        let genesis = N::BlockHash::read_le(&mut r)?;
        let root = Field::read_le(&mut r)?;
        let owner = Address::read_le(&mut r)?;
        let edition = u16::read_le(&mut r)?;
        let checksum = Field::read_le(&mut r)?;
        let public_key = Box::new(<[u8; 1952]>::read_le(&mut r)?);
        let sharing = <[u8; 64]>::read_le(&mut r)?;
        let inputs = usize::from(u8::read_le(&mut r)?);
        if inputs > N::MAX_INPUTS {
            return Err(error("Too many record inputs"));
        }
        let mut historical = Vec::with_capacity(inputs);
        for _ in 0..inputs {
            let seal = Field::<N>::read_le(&mut r)?;
            historical.push(if seal.is_zero() { None } else { Some((seal, Proof::read_authorization(&mut r)?)) });
        }
        let count = usize::from(u8::read_le(&mut r)?);
        if count > N::MAX_OUTPUTS {
            return Err(error("Too many record deliveries"));
        }
        let deliveries =
            (0..count).map(|_| <[u8; 1088]>::read_le(&mut r).map(Box::new)).collect::<IoResult<Vec<_>>>()?;
        let signature = Box::new(<[u8; 3309]>::read_le(r)?);
        Ok(Self { genesis, root, owner, edition, checksum, public_key, sharing, historical, deliveries, signature })
    }
}

impl<N: Network> Execution<N> {
    /// The storage value uses the length-prefixed proof bytes. Version 2 adds the account envelope.
    pub fn stored_proof(&self) -> Result<Option<Vec<u8>>> {
        let Some(proof) = &self.proof else { return Ok(None) };
        let mut bytes = Vec::new();
        if self.account.is_some() {
            bytes.push(2);
        } else if self.legacy.is_some() {
            bytes.push(3);
        }
        proof.write_le(&mut bytes)?;
        if let Some(auth) = self.account() {
            auth.write_le(&mut bytes)?;
        }
        if let Some(binding) = self.legacy_signer() {
            binding.write_le(&mut bytes)?;
        }
        Ok(Some(bytes))
    }

    pub fn from_stored(
        transitions: impl Iterator<Item = Transition<N>>,
        root: N::StateRoot,
        proof: Option<Vec<u8>>,
    ) -> Result<Self> {
        let Some(bytes) = proof else { return Self::from(transitions, root, None) };
        let mut input = bytes.as_slice();
        let account = input.first() == Some(&2);
        let legacy = input.first() == Some(&3);
        if account || legacy {
            input = &input[1..];
        }
        let mut execution = Self::from(transitions, root, Some(Proof::read_le_unchecked(&mut input)?))?;
        if account {
            execution.attach_account(AccountExecution::read_le(&mut input)?)?;
        }
        if legacy {
            execution.attach_legacy_signer(LegacySigner::read_le(&mut input)?)?;
        }
        ensure!(input.is_empty(), "Trailing stored execution data");
        Ok(execution)
    }
}

impl<N: Network> FromBytes for Execution<N> {
    /// Reads the execution from a buffer, either with or without checking the data.
    fn read_le_with_unchecked<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 && !(matches!(version, 2 | 3) && N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some()) {
            return Err(error("Invalid execution version"));
        }
        // Read the number of transitions.
        let num_transitions = u8::read_le(&mut reader)?;
        // Ensure the number of transitions is nonzero.
        if num_transitions == 0 {
            return Err(error("Execution (from 'read_le') has no transitions"));
        }
        // Ensure the number of transitions is within bounds.
        if num_transitions as usize > Transaction::<N>::MAX_TRANSITIONS {
            return Err(error(format!(
                "Execution (from 'read_le') has too many transitions ({} > {})",
                num_transitions,
                Transaction::<N>::MAX_TRANSITIONS
            )));
        }
        // Read the transitions.
        let transitions = (0..num_transitions)
            .map(|_| Transition::read_le_with_unchecked(&mut reader, unchecked))
            .collect::<IoResult<Vec<_>>>()?;
        // Read the global state root.
        let global_state_root = N::StateRoot::read_le(&mut reader)?;
        // Read the proof variant.
        let proof_variant = u8::read_le(&mut reader)?;
        // Read the proof.
        let proof = match proof_variant {
            0 => None,
            1 => Some(Proof::read_le_with_unchecked(&mut reader, unchecked)?),
            _ => return Err(error(format!("Invalid proof variant '{proof_variant}'"))),
        };
        // Return the new `Execution` instance.
        if version == 2 && transitions.len() != 1 {
            return Err(error("Expected one account transition"));
        }
        let mut execution =
            Self::from(transitions.into_iter(), global_state_root, proof).map_err(|e| error(e.to_string()))?;
        if version == 2 {
            execution.attach_account(AccountExecution::read_le(&mut reader)?).map_err(|e| error(e.to_string()))?;
        }
        if version == 3 {
            execution.attach_legacy_signer(LegacySigner::read_le(reader)?).map_err(|e| error(e.to_string()))?;
        }
        Ok(execution)
    }

    /// Reads the execution from a buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    /// Reads the execution from a buffer without checking the data.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, true)
    }
}

impl<N: Network> ToBytes for Execution<N> {
    /// Writes the execution to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        (if self.account.is_some() {
            2u8
        } else if self.legacy.is_some() {
            3u8
        } else {
            1u8
        })
        .write_le(&mut writer)?;
        // Write the number of transitions.
        (u8::try_from(self.transitions.len()).map_err(|e| error(e.to_string()))?).write_le(&mut writer)?;
        // Write the transitions.
        for transition in self.transitions.values() {
            transition.write_le(&mut writer)?;
        }
        // Write the global state root.
        self.global_state_root.write_le(&mut writer)?;
        // Write the proof.
        match self.proof {
            None => 0u8.write_le(&mut writer)?,
            Some(ref proof) => {
                1u8.write_le(&mut writer)?;
                proof.write_le(&mut writer)?;
            }
        }
        if let Some(auth) = self.account() {
            auth.write_le(&mut writer)?;
        }
        if let Some(binding) = self.legacy_signer() {
            binding.write_le(&mut writer)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        // Construct a new execution.
        let expected = crate::transaction::execution::test_helpers::sample_execution(rng, 0);

        // Check the byte representation.
        let expected_bytes = expected.to_bytes_le()?;
        assert_eq!(expected, Execution::read_le(&expected_bytes[..])?);
        assert_eq!(expected, Execution::read_le_unchecked(&expected_bytes[..])?);
        Ok(())
    }
}
