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

use console::{
    account::{DeliveryKeys, ZAddress, ZRecord},
    program::{DeliveryRequest, Literal, Value},
};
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
    serial_commitment: Field<N>,
    ek_hash: [u8; 32],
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
        let mut keys = DeliveryKeys::default();
        let id = keys.insert(recipient.clone())?;
        Self::prove_with_keys(genesis, None, amount, 0, &[(id, amount)], &keys, rng)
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
        let mut request = DeliveryRequest::new(change)?;
        let owner = Value::from(Literal::Transparent(request.add_destination(recipient.clone())?));
        Self::prove_request(genesis, Some(input), 0, 0, &[(owner, amount)], &request, rng)
    }

    /// Releases a whole note to its signer's transparent account.
    pub fn unshield<R: Rng + CryptoRng>(genesis: N::BlockHash, input: &ZInput<N>, rng: &mut R) -> Result<Self> {
        Self::prove_with_keys(genesis, Some(input), 0, input.opening.amount, &[], &DeliveryKeys::default(), rng)
    }

    /// Resolves program outputs against the wallet request and returns any remainder to its signer.
    pub fn prove_request<R: Rng + CryptoRng>(
        genesis: N::BlockHash,
        input: Option<&ZInput<N>>,
        deposit: u64,
        withdrawal: u64,
        outputs: &[(Value<N>, u64)],
        request: &DeliveryRequest<N>,
        rng: &mut R,
    ) -> Result<Self> {
        ensure!(outputs.len() <= 2, "Too many private outputs");
        let mut remaining = match input {
            Some(note) => {
                ensure!(
                    deposit == 0 && request.keys().resolve(request.signer())?.owner::<N>()? == note.opening.owner,
                    "Incorrect spending identity"
                );
                note.opening.amount
            }
            None => deposit,
        }
        .checked_sub(withdrawal)
        .ok_or_else(|| anyhow!("Excess withdrawal"))?;
        let mut recipients = Vec::with_capacity(2);
        for (owner, amount) in outputs {
            ensure!(*amount > 0, "Empty output");
            remaining = remaining.checked_sub(*amount).ok_or_else(|| anyhow!("Excess payment"))?;
            recipients.push((request.resolve(owner)?.identity(), *amount));
        }
        if remaining != 0 {
            ensure!(input.is_some() && withdrawal == 0, "Unbalanced public flow");
            recipients.push((request.signer(), remaining));
        }
        Self::prove_with_keys(genesis, input, deposit, withdrawal, &recipients, request.keys(), rng)
    }

    /// Resolves each output identity against an unsigned wallet request before creating the proof.
    pub fn prove_with_keys<R: Rng + CryptoRng>(
        genesis: N::BlockHash,
        input: Option<&ZInput<N>>,
        deposit: u64,
        withdrawal: u64,
        destinations: &[(TAddress, u64)],
        keys: &DeliveryKeys,
        rng: &mut R,
    ) -> Result<Self> {
        ensure!(N::CREDITS_Z_ACTIVATION_HEIGHT.is_some() && destinations.len() <= 2, "Invalid Z request");
        let (root, nullifier, owner) = match input {
            Some(input) => (input.root, input.opening.nullifier()?, input.opening.owner),
            None => (Field::zero(), Field::zero(), Field::zero()),
        };
        let mut outputs = Vec::with_capacity(destinations.len());
        let mut openings = Vec::with_capacity(destinations.len());
        for (address, amount) in destinations {
            let (record, opening) = ZRecord::seal(genesis, keys.resolve(*address)?, *amount, rng)?;
            outputs.push(record);
            openings.push(opening);
        }
        let (serial_commitment, ek_hash) = match input {
            Some(input) => (input.opening.serial_commitment()?, input.opening.ek_hash),
            None => (Field::zero(), [0; 32]),
        };
        let mut transfer =
            Self { deposit, withdrawal, root, nullifier, serial_commitment, ek_hash, outputs, proof: Vec::new() };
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
        ensure!(
            self.serial_commitment.is_zero() == (self.deposit != 0) && (self.deposit == 0 || self.ek_hash == [0; 32]),
            "Invalid serial-key disclosure"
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
            self.serial_commitment,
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
        kem: KemBinding,
    ) -> Result<SignedBuiltin<N>> {
        let signer = TAddress::from_signer(key, kem);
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
        body.base_fee = body.minimum_base_fee_for(match key {
            ZSigningKey::P521(_) => BuiltinScheme::P521,
            ZSigningKey::MlDsa65(_) => BuiltinScheme::MlDsa65,
        })?;
        let mut signed = SignedBuiltin::sign_identity(body, key, kem)?;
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
        let BuiltinAddress::Transparent(identity) = self.body.signer else {
            bail!("Z transfers require a transparent signer")
        };
        if z.deposit == 0 {
            let BuiltinAuthorization::Transparent(signature) = &self.authorization else {
                bail!("Missing spending signature")
            };
            let serial =
                z.serial_commitment.to_bytes_le()?.try_into().map_err(|_| anyhow!("Invalid serial commitment"))?;
            ensure!(
                signature.kem_binding() == KemBinding::from_receiving_keys(z.ek_hash, serial)?,
                "Incorrect receiving keys for spend"
            );
        }
        let owner = N::hash_bhp1024(&identity.as_bytes().to_bits_le())?;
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
        if self.deposit == 0 {
            self.serial_commitment.write_le(&mut writer)?;
            writer.write_all(&self.ek_hash)?;
        }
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
        let (serial_commitment, ek_hash) = if deposit == 0 {
            (Field::read_le(&mut reader)?, <[u8; 32]>::read_le(&mut reader)?)
        } else {
            (Field::zero(), [0; 32])
        };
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
        let transfer = Self { deposit, withdrawal, root, nullifier, serial_commitment, ek_hash, outputs, proof };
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
        let mut keys = DeliveryKeys::default();
        let destination = [(address.identity(), 19)];
        assert!(ZTransfer::<N>::prove_with_keys(genesis, None, 19, 0, &destination, &keys, rng).is_err());
        keys.insert(signer.address(&ZViewKey::generate(rng))?)?;
        assert!(ZTransfer::<N>::prove_with_keys(genesis, None, 19, 0, &destination, &keys, rng).is_err());
        let public_only = [(TAddress::from_signer(signer, KemBinding::NONE), 19)];
        assert!(ZTransfer::<N>::prove_with_keys(genesis, None, 19, 0, &public_only, &keys, rng).is_err());
        let transfer = shield?;
        let mut inflated = transfer.clone();
        inflated.deposit -= 1;
        assert!(inflated.sign(genesis, Default::default(), 500, 0, [2; 32], signer, address.kem_binding()).is_err());
        let deposit = transfer.sign(genesis, Default::default(), 500, 0, [2; 32], signer, address.kem_binding())?;
        let output = &deposit.z_transfer().ok_or_else(|| anyhow!("Missing shield"))?.outputs()[0];
        let opening = output.open(genesis, &address, &view)?;
        assert_eq!(opening.amount, 19);
        let input = ZInput::from_history(opening, &[output.commitment])?;
        let payment = ZTransfer::pay(genesis, &input, &address, 8, &address, rng)?;
        let sign =
            |z: ZTransfer<N>| z.sign(genesis, Default::default(), 500, 0, [3; 32], signer, address.kem_binding());
        assert!(payment.clone().sign(genesis, Default::default(), 500, 0, [3; 32], signer, KemBinding::NONE).is_err());
        let mut substituted = payment.clone();
        substituted.ek_hash[0] ^= 1;
        assert!(sign(substituted).is_err());
        let mut substituted = payment.clone();
        substituted.serial_commitment += Field::one();
        assert!(sign(substituted).is_err());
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
        assert!(
            payment
                .sign(genesis, Default::default(), 500, 0, [4; 32], ZSigningKey::MlDsa65(&wrong), address.kem_binding())
                .is_err()
        );
        Ok(())
    }
}
