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

impl<N: Network> FromBytes for ConfirmedTransaction<N> {
    /// Reads the confirmed transaction from a buffer, either with or without checking the data.
    fn read_le_with_unchecked<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        let variant = u8::read_le(&mut reader)?;
        if variant > 7 {
            return Err(error(format!("Failed to decode confirmed transaction variant {variant}")));
        }
        let index = u32::read_le(&mut reader)?;
        let transaction = Transaction::<N>::read_le_with_unchecked(&mut reader, unchecked)?;
        let rejected = match variant {
            2 | 3 => Some(Rejected::<N>::read_le_with_unchecked(&mut reader, unchecked)?),
            _ => None,
        };
        let count = usize::from(NumFinalizeSize::read_le(&mut reader)?);
        match variant {
            4 | 6 => Self::check_intent_operation_count(&transaction, count).map_err(error)?,
            5 | 7 if count != 1 => return Err(error("Expected one built-in fee debit")),
            _ if count > N::MAX_COMMANDS => {
                return Err(error(format!(
                    "Too many confirmed transaction finalize operations ({count} > {})",
                    N::MAX_COMMANDS
                )));
            }
            _ => {}
        }
        let finalize = (0..count).map(|_| FromBytes::read_le(&mut reader)).collect::<IoResult<Vec<_>>>()?;
        match (variant, rejected) {
            (0, None) => Self::accepted_deploy(index, transaction, finalize),
            (1, None) => Self::accepted_execute(index, transaction, finalize),
            (2, Some(rejected)) => Self::rejected_deploy(index, transaction, rejected, finalize),
            (3, Some(rejected)) => Self::rejected_execute(index, transaction, rejected, finalize),
            (6, None) => Self::accepted_proofless_execution(index, transaction, finalize),
            (7, None) => Self::rejected_proofless_execution(index, transaction, finalize),
            (4, None) => Self::accepted_builtin(index, transaction, finalize),
            (5, None) => Self::rejected_builtin(index, transaction, finalize),
            _ => return Err(error("Invalid confirmed transaction payload")),
        }
        .map_err(error)
    }

    /// Reads the confirmed transaction from a buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    /// Reads the confirmed transaction from a buffer without checking the data.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, true)
    }

    fn from_bytes_le(bytes: &[u8]) -> Result<Self> {
        Ok(FramedConfirmedTransaction::read_le(bytes)?.0)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Ok(FramedConfirmedTransaction::read_le_with_unchecked(bytes, true)?.0)
    }
}

pub(super) struct FramedConfirmedTransaction<N: Network>(pub(super) ConfirmedTransaction<N>);

impl<N: Network> FromBytes for FramedConfirmedTransaction<N> {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    fn read_le_with_unchecked<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        let receipt = ConfirmedTransaction::read_le_with_unchecked(&mut reader, unchecked)?;
        if receipt.transaction().requires_strict_receipt() && reader.read(&mut [0])? != 0 {
            return Err(error("Trailing bytes in built-in receipt"));
        }
        Ok(Self(receipt))
    }
}

impl<N: Network> ToBytes for ConfirmedTransaction<N> {
    /// Writes the confirmed transaction to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        let variant = match self {
            Self::AcceptedDeploy(..) => 0u8,
            Self::AcceptedExecute(..) => 1,
            Self::RejectedDeploy(..) => 2,
            Self::RejectedExecute(..) => 3,
            Self::AcceptedBuiltin(..) => 4,
            Self::RejectedBuiltin(..) => 5,
            Self::AcceptedProoflessExecution(..) => 6,
            Self::RejectedProoflessExecution(..) => 7,
        };
        variant.write_le(&mut writer)?;
        self.index().write_le(&mut writer)?;
        self.transaction().write_le(&mut writer)?;
        if let Some(rejected) = self.to_rejected() {
            rejected.write_le(&mut writer)?;
        }
        NumFinalizeSize::try_from(self.num_finalize()).map_err(error)?.write_le(&mut writer)?;
        self.finalize_operations().iter().try_for_each(|op| op.write_le(&mut writer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bytes() {
        for expected in crate::transactions::confirmed::test_helpers::sample_confirmed_transactions() {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(expected, ConfirmedTransaction::read_le(&expected_bytes[..]).unwrap());
            assert_eq!(expected, ConfirmedTransaction::read_le_unchecked(&expected_bytes[..]).unwrap());
        }
    }
}
