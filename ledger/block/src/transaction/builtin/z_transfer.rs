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

use console::account::{ZAddress, ZRecord, ZSigningKey};
pub use snarkvm_synthesizer_snark::z_pool::ZInput;
use snarkvm_synthesizer_snark::{Proof, z_pool::ZStatement};

use super::*;

/// Public flows, private-input anchor, encrypted outputs and one hiding Varuna proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZTransfer<N: Network> {
    deposit: u64,
    withdrawal: u64,
    root: Field<N>,
    nullifier: Field<N>,
    outputs: Vec<ZRecord<N>>,
    proof: Vec<u8>,
}

impl<N: Network> ZTransfer<N> {
    pub const fn deposit(&self) -> u64 {
        self.deposit
    }

    pub const fn withdrawal(&self) -> u64 {
        self.withdrawal
    }

    pub const fn root(&self) -> Field<N> {
        self.root
    }

    pub const fn nullifier(&self) -> Field<N> {
        self.nullifier
    }

    pub fn outputs(&self) -> &[ZRecord<N>] {
        &self.outputs
    }

    /// Moves public T credits into one encrypted note.
    pub fn shield<R: Rng + CryptoRng>(
        genesis: N::BlockHash,
        recipient: &ZAddress,
        amount: u64,
        rng: &mut R,
    ) -> Result<Self> {
        Self::build(genesis, None, amount, 0, &[(recipient, amount)], rng)
    }

    /// Spends a note and returns any change to the same spend identity.
    pub fn pay<R: Rng + CryptoRng>(
        genesis: N::BlockHash,
        input: &ZInput<N>,
        recipient: &ZAddress,
        amount: u64,
        change: &ZAddress,
        rng: &mut R,
    ) -> Result<Self> {
        ensure!(change.owner::<N>()? == input.opening.owner, "Unexpected Z change owner");
        ensure!(amount > 0 && amount <= input.opening.amount, "Invalid Z payment amount");
        let rest = input.opening.amount - amount;
        let outputs = [(recipient, amount), (change, rest)];
        Self::build(genesis, Some(input), 0, 0, &outputs[..if rest == 0 { 1 } else { 2 }], rng)
    }

    /// Releases a whole note to its signer's transparent account.
    pub fn unshield<R: Rng + CryptoRng>(genesis: N::BlockHash, input: &ZInput<N>, rng: &mut R) -> Result<Self> {
        Self::build(genesis, Some(input), 0, input.opening.amount, &[], rng)
    }

    fn build<R: Rng + CryptoRng>(
        genesis: N::BlockHash,
        input: Option<&ZInput<N>>,
        deposit: u64,
        withdrawal: u64,
        destinations: &[(&ZAddress, u64)],
        rng: &mut R,
    ) -> Result<Self> {
        ensure!(N::CREDITS_Z_ACTIVATION_HEIGHT.is_some(), "Z pool is disabled");
        let (root, nullifier, owner) = match input {
            Some(input) => (input.root, input.opening.nullifier()?, input.opening.owner),
            None => (Field::zero(), Field::zero(), Field::zero()),
        };
        let mut outputs = Vec::with_capacity(destinations.len());
        let mut openings = Vec::with_capacity(destinations.len());
        for (address, amount) in destinations {
            let (record, opening) = ZRecord::seal(genesis, address, *amount, rng)?;
            outputs.push(record);
            openings.push(opening);
        }
        let mut transfer = Self { deposit, withdrawal, root, nullifier, outputs, proof: Vec::new() };
        transfer.validate_shape()?;
        transfer.proof = transfer.statement(owner)?.prove(input, &openings, rng)?.to_bytes_le()?;
        Ok(transfer)
    }

    fn validate_shape(&self) -> Result<()> {
        ensure!(N::CREDITS_Z_ACTIVATION_HEIGHT.is_some(), "Z pool is disabled");
        ensure!(
            self.root.is_zero() == (self.deposit != 0) && self.nullifier.is_zero() == (self.deposit != 0),
            "Invalid Z input"
        );
        ensure!(
            matches!((self.deposit, self.withdrawal, self.outputs.len()), (1.., 0, 1) | (0, 0, 1..=2) | (0, 1.., 0)),
            "Invalid Z flows"
        );
        ensure!(self.outputs.iter().all(|r| !r.commitment.is_zero()), "Empty Z commitment");
        ensure!(
            self.outputs.len() < 2 || self.outputs[0].commitment != self.outputs[1].commitment,
            "Duplicate Z outputs"
        );
        Ok(())
    }

    fn statement(&self, owner: Field<N>) -> Result<ZStatement<N>> {
        ZStatement::new(
            self.root,
            self.nullifier,
            if self.deposit > 0 { Field::zero() } else { owner },
            self.deposit,
            self.withdrawal,
            &self.outputs,
        )
    }

    fn action(&self) -> Result<BuiltinAction<N>> {
        self.validate_shape()?;
        ensure!(self.proof.len() == ZStatement::<N>::proof_size()?, "Invalid Z proof length");
        let bytes = self.to_bytes_le()?;
        Ok(BuiltinAction::ZTransfer {
            digest: N::hash_bhp1024(&to_bits_le![b"aleo/z/transfer/v1", bytes])?,
            length: u16::try_from(bytes.len())?,
        })
    }

    /// Authorizes the proof, ciphertexts, public fees and chain context in one native signature.
    pub fn sign(
        self,
        genesis: N::BlockHash,
        state_root: N::StateRoot,
        expires_at: u32,
        priority_fee: u64,
        salt: [u8; 32],
        key: ZSigningKey<'_>,
    ) -> Result<SignedBuiltin<N>> {
        let signer = match key {
            ZSigningKey::P521(key) => TAddress::from_p521_public_key(&p521_builtin_public_key(key))?,
            ZSigningKey::MlDsa65(key) => TAddress::from_ml_dsa_65_public_key(&key.public_key())?,
        };
        let mut body = BuiltinBody {
            network: N::ID,
            genesis,
            state_root,
            expires_at,
            base_fee: 0,
            priority_fee,
            salt,
            signer: BuiltinAddress::Transparent(signer),
            action: self.action()?,
        };
        body.base_fee = body.minimum_base_fee()?;
        let mut signed = match key {
            ZSigningKey::P521(key) => SignedBuiltin::sign_p521(body, key)?,
            ZSigningKey::MlDsa65(key) => SignedBuiltin::sign_ml_dsa_65(body, key)?,
        };
        signed.z_transfer = Some(Box::new(self));
        signed.verify_z_proof()?;
        Ok(signed)
    }
}

impl<N: Network> SignedBuiltin<N> {
    pub fn z_transfer(&self) -> Option<&ZTransfer<N>> {
        self.z_transfer.as_deref()
    }

    pub(super) fn check_z_payload(&self) -> Result<()> {
        match (&self.body.action, &self.z_transfer) {
            (BuiltinAction::ZTransfer { .. }, Some(z)) => {
                ensure!(self.body.action == z.action()?, "Z payload mismatch")
            }
            (BuiltinAction::ZTransfer { .. }, None) | (_, Some(_)) => bail!("Unexpected or missing Z payload"),
            _ => (),
        }
        Ok(())
    }

    /// The owner is derived from the verified transaction key, never supplied by the prover.
    pub fn verify_z_proof(&self) -> Result<()> {
        let Some(z) = self.z_transfer() else { return Ok(()) };
        let owner = match &self.authorization {
            BuiltinAuthorization::P521 { public_key, .. } => ZAddress::p521_owner(public_key)?,
            BuiltinAuthorization::MlDsa65(auth) => ZAddress::ml_dsa_65_owner(&auth.public_key)?,
            _ => bail!("Z transfers require a transparent signer"),
        };
        let mut bytes = z.proof.as_slice();
        // The proof encoding starts with a version, a circuit count and one instance count.
        ensure!(bytes.starts_with(&[1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]), "Invalid Z proof header");
        let proof = Proof::<N>::read_le(&mut bytes)?;
        ensure!(bytes.is_empty() && proof.to_bytes_le()? == z.proof, "Noncanonical Z proof");
        z.statement(owner)?.verify(&proof)
    }
}

impl<N: Network> ToBytes for ZTransfer<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.deposit.write_le(&mut writer)?;
        self.withdrawal.write_le(&mut writer)?;
        self.root.write_le(&mut writer)?;
        self.nullifier.write_le(&mut writer)?;
        u8::try_from(self.outputs.len()).map_err(error)?.write_le(&mut writer)?;
        for output in &self.outputs {
            writer.write_all(output.kem.as_slice())?;
            output.commitment.write_le(&mut writer)?;
            output.encrypted.write_le(&mut writer)?;
        }
        writer.write_all(&self.proof)
    }
}

impl<N: Network> FromBytes for ZTransfer<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        if N::CREDITS_Z_ACTIVATION_HEIGHT.is_none() {
            return Err(error("Z pool disabled"));
        }
        let deposit = u64::read_le(&mut reader)?;
        let withdrawal = u64::read_le(&mut reader)?;
        let root = Field::read_le(&mut reader)?;
        let nullifier = Field::read_le(&mut reader)?;
        let count = u8::read_le(&mut reader)?;
        if count > 2 {
            return Err(error("Too many Z outputs"));
        }
        let mut outputs = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let kem = Box::new(<[u8; 1088]>::read_le(&mut reader)?);
            let commitment = Field::read_le(&mut reader)?;
            let encrypted = Field::read_le(&mut reader)?;
            outputs.push(ZRecord { kem, commitment, encrypted });
        }
        let mut proof = vec![0; ZStatement::<N>::proof_size().map_err(error)?];
        reader.read_exact(&mut proof)?;
        let transfer = Self { deposit, withdrawal, root, nullifier, outputs, proof };
        transfer.validate_shape().map_err(error)?;
        Ok(transfer)
    }

    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let transfer = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing Z transfer bytes");
        Ok(transfer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::account::ZViewKey;

    #[test]
    fn test_z_proof_binding() -> Result<()> {
        type N = TestnetV0;
        let rng = &mut TestRng::fixed(307);
        let key = MlDsa65SigningKey::from_seed(&[23; 32]);
        let signer = ZSigningKey::MlDsa65(&key);
        let view = ZViewKey::generate(rng);
        let address = signer.address(&view)?;
        let genesis = Default::default();
        let shield = ZTransfer::<N>::shield(genesis, &address, 19, rng);
        if N::CREDITS_Z_ACTIVATION_HEIGHT.is_none() {
            assert!(shield.is_err());
            return Ok(());
        }
        let transfer = shield?;
        let mut inflated = transfer.clone();
        inflated.deposit -= 1;
        assert!(inflated.sign(genesis, Default::default(), 500, 0, [2; 32], signer).is_err());
        let deposit = transfer.sign(genesis, Default::default(), 500, 0, [2; 32], signer)?;
        let output = &deposit.z_transfer().ok_or_else(|| anyhow!("Missing shield"))?.outputs()[0];
        let opening = output.open(genesis, &address, &view)?;
        assert_eq!(opening.amount, 19);
        let input = ZInput::from_history(opening, &[output.commitment])?;
        let payment = ZTransfer::pay(genesis, &input, &address, 8, &address, rng)?;
        let sign = |z: ZTransfer<N>| z.sign(genesis, Default::default(), 500, 0, [3; 32], signer);
        let valid = sign(payment.clone())?;
        valid.verify()?;
        let mut encoded = valid.to_bytes_le()?;
        assert_eq!(SignedBuiltin::<N>::from_bytes_le(&encoded)?, valid);
        encoded.push(0);
        assert!(SignedBuiltin::<N>::from_bytes_le(&encoded).is_err());
        encoded.pop();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        assert!(SignedBuiltin::<N>::from_bytes_le(&encoded).is_err());
        let tx = Transaction::from_builtin(valid)?;
        let json = serde_json::to_value(&tx)?;
        for field in ["payload", "length", "digest"] {
            let mut missing = json.clone();
            missing["builtin"]["body"][field] = serde_json::Value::Null;
            assert!(serde_json::from_value::<Transaction<N>>(missing).is_err());
        }
        let mut extra = json.clone();
        extra["builtin"]["body"]["amount"] = serde_json::json!(8);
        assert!(serde_json::from_value::<Transaction<N>>(extra).is_err());
        let mut truncated = json;
        truncated["builtin"]["body"]["payload"] = serde_json::json!([1, 2]);
        assert!(serde_json::from_value::<Transaction<N>>(truncated).is_err());
        let mut invalid = payment.clone();
        invalid.outputs[0].encrypted += Field::one();
        assert!(sign(invalid).is_err());
        let mut invalid = payment.clone();
        invalid.outputs[1].kem[0] ^= 1;
        assert!(sign(invalid).is_err());
        let mut invalid = payment.clone();
        invalid.nullifier += Field::one();
        assert!(sign(invalid).is_err());
        let mut invalid = payment.clone();
        invalid.root += Field::one();
        assert!(sign(invalid).is_err());
        let mut invalid = payment.clone();
        invalid.proof[2] = 1;
        assert!(sign(invalid).is_err());
        let wrong = MlDsa65SigningKey::from_seed(&[24; 32]);
        assert!(payment.sign(genesis, Default::default(), 500, 0, [4; 32], ZSigningKey::MlDsa65(&wrong)).is_err());
        Ok(())
    }
}
