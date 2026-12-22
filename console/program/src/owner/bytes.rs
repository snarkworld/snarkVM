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
        if version == 3 && N::CREDITS_T_ACTIVATION_HEIGHT.is_some() {
            let genesis = N::BlockHash::read_le(&mut reader)?;
            if u8::read_le(&mut reader)? != 0 {
                return Err(error("Expected a legacy administrator"));
            }
            let previous = Address::read_le(&mut reader)?;
            let signature = Signature::read_le(&mut reader)?;
            if u8::read_le(&mut reader)? != 1 {
                return Err(error("Expected a new administrator identity"));
            }
            return Ok(Self::Transfer { genesis, previous, signature, successor: TAddress::read_le(reader)? });
        }
        if version == 2 && N::IDENTITY_SIGNATURE_HEIGHT.is_some() {
            let genesis = N::BlockHash::read_le(&mut reader)?;
            let signature = IdentitySignature::read_le(&mut reader)?;
            let previous = match u8::read_le(&mut reader)? {
                0 => None,
                1 if u8::read_le(&mut reader)? == 0 => {
                    Some((Address::read_le(&mut reader)?, Signature::read_le(&mut reader)?))
                }
                _ => return Err(error("Invalid handoff flag")),
            };
            return Ok(Self::Identity { genesis, signature, previous });
        }
        // Ensure the version is valid.
        if version != 1 {
            return Err(error("Invalid program owner version"));
        }

        // Read the address.
        let address = Address::read_le(&mut reader)?;
        // Read the signature.
        let signature = Signature::read_le(&mut reader)?;

        // Return the program owner.
        Ok(Self::from(address, signature))
    }
}

impl<N: Network> ToBytes for ProgramOwner<N> {
    /// Writes the program owner to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        if !self.is_enabled() {
            return Err(error("Inactive program owner version"));
        }
        match self {
            Self::Legacy(address, signature) => {
                1u8.write_le(&mut writer)?;
                address.write_le(&mut writer)?;
                signature.write_le(&mut writer)
            }
            Self::Transfer { genesis, previous, signature, successor } => {
                3u8.write_le(&mut writer)?;
                genesis.write_le(&mut writer)?;
                0u8.write_le(&mut writer)?;
                previous.write_le(&mut writer)?;
                signature.write_le(&mut writer)?;
                1u8.write_le(&mut writer)?;
                successor.write_le(writer)
            }
            Self::Identity { genesis, signature, previous } => {
                2u8.write_le(&mut writer)?;
                genesis.write_le(&mut writer)?;
                signature.write_le(&mut writer)?;
                previous.is_some().write_le(&mut writer)?;
                if let Some((admin, sig)) = previous {
                    0u8.write_le(&mut writer)?;
                    admin.write_le(&mut writer)?;
                    sig.write_le(&mut writer)?;
                }
                Ok(())
            }
        }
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
