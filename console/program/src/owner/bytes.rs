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

impl<N: Network> FromBytes for ProgramOwner<N> {
    /// Reads the program owner from a buffer.
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        let valid = match version {
            1 => true,
            2 => N::CREDITS_T_ACTIVATION_HEIGHT.is_some(),
            3 => N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some(),
            _ => false,
        };
        if !valid {
            return Err(error("Invalid program owner version"));
        }

        // Read the address.
        let address = Address::read_le(&mut reader)?;
        // Read the signature.
        let signature = (version != 3).then(|| Signature::read_le(&mut reader)).transpose()?;

        // Return the program owner.
        let mut owner = Self { address, signature, alias: None };
        if version >= 2 {
            let genesis = N::BlockHash::read_le(&mut reader)?;
            let program = ProgramID::read_le(&mut reader)?;
            let mut public_key = [0; 1952];
            let mut authorization = [0; 3309];
            reader.read_exact(&mut public_key)?;
            reader.read_exact(&mut authorization)?;
            owner.alias = Some(Box::new(ProgramAlias { genesis, program, public_key, authorization }));
        }
        Ok(owner)
    }
}

impl<N: Network> ToBytes for ProgramOwner<N> {
    /// Writes the program owner to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        (if self.is_account() {
            3u8
        } else if self.alias.is_some() {
            2u8
        } else {
            1u8
        })
        .write_le(&mut writer)?;
        // Write the address.
        self.address.write_le(&mut writer)?;
        // Write the signature.
        if let Some(signature) = &self.signature {
            signature.write_le(&mut writer)?;
        }
        if let Some(alias) = &self.alias {
            alias.genesis.write_le(&mut writer)?;
            alias.program.write_le(&mut writer)?;
            writer.write_all(&alias.public_key)?;
            writer.write_all(&alias.authorization)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_console_network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_bytes() -> Result<()> {
        // Construct a new program owner.
        let expected = test_helpers::sample_program_owner();

        // Check the byte representation.
        let expected_bytes = expected.to_bytes_le()?;
        assert_eq!(expected, ProgramOwner::read_le(&expected_bytes[..])?);
        assert!(ProgramOwner::<CurrentNetwork>::read_le(&expected_bytes[1..]).is_err());
        Ok(())
    }
}
