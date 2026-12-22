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

mod blake2b;

use std::any::Any;

use circuit::{
    Aleo,
    Inject,
    Mode,
    environment::prelude::{FromBits as _, Ternary as _, ToField as _, Zero as _},
};
use console::{
    account::{KemBinding, ZOpening, ZRecord, ZViewKey},
    collections::merkle_tree::MerklePath,
    types::{Field, U64},
};
use snarkvm_algorithms::snark::varuna::VarunaVersion;

use super::*;

pub const DEPTH: u8 = 32;
const NAME: &str = "credits.aleo/z_transfer";
const VERSION: VarunaVersion = VarunaVersion::V3;
type Keys<N> = (ProvingKey<N>, VerifyingKey<N>);
type Path<N> = MerklePath<N, DEPTH>;

/// The private membership witness for one unspent note.
pub struct ZInput<N: Network> {
    pub opening: ZOpening<N>,
    pub root: Field<N>,
    path: Path<N>,
}

/// The empty sibling has the same representation at every level of the sparse tree.
pub fn empty<N: Network>() -> Result<Field<N>> {
    N::hash_psd2(&[Field::one(), Field::zero(), Field::zero()])
}

pub fn leaf<N: Network>(commitment: Field<N>) -> Result<Field<N>> {
    N::hash_psd4(&[Field::zero(), commitment])
}

pub fn parent<N: Network>(left: Field<N>, right: Field<N>) -> Result<Field<N>> {
    N::hash_psd2(&[Field::one(), left, right])
}

impl<N: Network> ZInput<N> {
    /// Rebuilds a private authentication path from the ordered outputs of accepted transactions.
    pub fn from_history(opening: ZOpening<N>, history: &[Field<N>]) -> Result<Self> {
        let cm = opening.commitment()?;
        let position = history.iter().position(|x| *x == cm).ok_or_else(|| anyhow!("Missing Z commitment"))?;
        let mut index = position;
        let mut nodes = history.iter().copied().map(leaf).collect::<Result<Vec<_>>>()?;
        let mut siblings = Vec::with_capacity(DEPTH as usize);
        let empty = empty()?;
        for _ in 0..DEPTH {
            siblings.push(nodes.get(index ^ 1).copied().unwrap_or(empty));
            nodes = nodes
                .chunks(2)
                .map(|pair| parent(pair[0], pair.get(1).copied().unwrap_or(empty)))
                .collect::<Result<_>>()?;
            index >>= 1;
        }
        ensure!(nodes.len() == 1, "Z commitment tree full");
        let path = Path::try_from((U64::new(u64::try_from(position)?), siblings))?;
        ensure!(N::verify_merkle_path_psd(&path, &nodes[0], &vec![cm]), "Invalid Z path");
        Ok(Self { opening, root: nodes[0], path })
    }
}

/// Public inputs are reconstructed from the checked signer, public flows and encrypted records.
pub struct ZStatement<N: Network>([Field<N>; 15]);

struct Witness<N: Network> {
    path: Path<N>,
    amount: u64,
    blind: Field<N>,
    serial_key: [u8; 64],
    ek: [u8; 1184],
    outputs: [(Field<N>, u64, Field<N>); 2],
}

impl<N: Network> Witness<N> {
    fn empty() -> Result<Self> {
        Ok(Self {
            path: Path::try_from((U64::zero(), vec![Field::zero(); DEPTH as usize]))?,
            amount: 0,
            blind: Field::zero(),
            serial_key: [0; 64],
            ek: [0; 1184],
            outputs: [(Field::zero(), 0, Field::zero()); 2],
        })
    }
}

fn cast<T: Any>(x: &dyn Any) -> Result<&T> {
    x.downcast_ref().ok_or_else(|| anyhow!("Unexpected Z circuit network"))
}

impl<N: Network> ZStatement<N> {
    pub fn new(
        root: Field<N>,
        nullifier: Field<N>,
        binding: KemBinding,
        owner: Field<N>,
        deposit: u64,
        withdrawal: u64,
        outputs: &[ZRecord<N>],
    ) -> Result<Self> {
        ensure!(outputs.len() <= 2, "Too many Z outputs");
        let mut values = [Field::zero(); 15];
        values[..5].copy_from_slice(&[root, nullifier, owner, Field::from_u64(deposit), Field::from_u64(withdrawal)]);
        if deposit == 0 {
            for (field, chunk) in values[5..9].iter_mut().zip_eq(binding.as_bytes().chunks_exact(16)) {
                *field = Field::from_u128(u128::from_le_bytes(chunk.try_into()?));
            }
        }
        for (slot, record) in values[9..].chunks_exact_mut(3).zip(outputs) {
            ensure!(!record.commitment.is_zero(), "Empty Z commitment");
            slot.copy_from_slice(&[record.commitment, record.encrypted, record.context()?]);
        }
        Ok(Self(values))
    }

    fn synthesize<A: Aleo<Network = N>>(&self, witness: &Witness<N>) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| {
            let public = self.0.map(|f| circuit::Field::<A>::new(Mode::Public, f));
            let [root, serial, owner, deposit, withdrawal, ..] = &public;
            let private = |f| circuit::Field::<A>::new(Mode::Private, f);
            let amount = |x| circuit::U64::<A>::new(Mode::Private, U64::new(x)).to_field();
            let domain = |name| circuit::Field::<A>::constant(Field::new_domain_separator(name));
            let note = |owner, value, blind| A::hash_psd4(&[domain(ZOpening::<N>::NOTE_DOMAIN), owner, value, blind]);
            let value = amount(witness.amount);
            let blind = private(witness.blind);
            let cm = note(owner.clone(), value.clone(), blind.clone());
            let path = circuit::merkle_tree::MerklePath::<A, DEPTH>::new(Mode::Private, witness.path.clone());
            let valid = A::verify_merkle_path_psd(&path, root, &vec![cm.clone()]);
            let absent = root.is_zero();
            A::assert_eq(value.is_zero(), absent.clone())?;
            A::assert(valid | &absent)?;
            let private_bits = |bytes: &[u8]| {
                bytes.to_bits_le().into_iter().map(|bit| circuit::Boolean::<A>::new(Mode::Private, bit)).collect_vec()
            };
            let secret = private_bits(&witness.serial_key);
            let mut receiving = 1u8.to_bits_le().into_iter().map(circuit::Boolean::<A>::constant).collect_vec();
            receiving.extend(blake2b::hash(ZViewKey::SERIAL_DOMAIN, &secret));
            receiving.extend(private_bits(&witness.ek));
            let digest = blake2b::hash(KemBinding::RECEIVE_DOMAIN, &receiving);
            for (limb, bits) in public[5..9].iter().zip_eq(digest.chunks_exact(128)) {
                let expected = circuit::Field::<A>::from_bits_le(bits);
                A::assert_eq(limb, circuit::Field::ternary(&absent, &circuit::Field::zero(), &expected))?;
            }
            let mut inputs = vec![domain(ZOpening::<N>::SERIAL_DOMAIN), cm];
            inputs.extend(secret.chunks_exact(128).map(circuit::Field::<A>::from_bits_le));
            let nullifier = A::hash_psd4(&inputs);
            A::assert_eq(serial, circuit::Field::ternary(&absent, &circuit::Field::zero(), &nullifier))?;
            let mut total = withdrawal.clone();
            for (slot, (owner, x, blind)) in public[9..].chunks_exact(3).zip_eq(witness.outputs) {
                let value = amount(x);
                let blind = private(blind);
                let active = !slot[0].is_zero();
                A::assert_eq(!value.is_zero(), active.clone())?;
                let cm = note(private(owner), value.clone(), blind.clone());
                let pad = A::hash_psd4(&[domain(ZOpening::<N>::MASK_DOMAIN), blind, slot[2].clone()]);
                A::assert_eq(&slot[0], circuit::Field::ternary(&active, &cm, &circuit::Field::zero()))?;
                A::assert_eq(&slot[1], circuit::Field::ternary(&active, &(&value + pad), &circuit::Field::zero()))?;
                total += value;
            }
            // All private values are 64-bit integers. Public flows come from canonical u64 fields.
            A::assert_eq(value + deposit, total)?;
            ensure!(A::is_satisfied(), "Unsatisfied Z transfer");
            Ok(A::eject_assignment_and_reset())
        })
    }

    fn assignment(&self, witness: &Witness<N>) -> Result<circuit::Assignment<N::Field>> {
        let result: Box<dyn Any> = match N::ID {
            MainnetV0::ID => {
                Box::new(cast::<ZStatement<MainnetV0>>(self)?.synthesize::<circuit::AleoV0>(cast(witness)?)?)
            }
            TestnetV0::ID => {
                Box::new(cast::<ZStatement<TestnetV0>>(self)?.synthesize::<circuit::AleoTestnetV0>(cast(witness)?)?)
            }
            _ => bail!("Unsupported Z network"),
        };
        result
            .downcast::<circuit::Assignment<N::Field>>()
            .map(|a| *a)
            .map_err(|_| anyhow!("Unexpected Z assignment type"))
    }

    fn keys() -> Result<&'static Keys<N>> {
        static MAIN: OnceLock<Result<Keys<MainnetV0>>> = OnceLock::new();
        static TEST: OnceLock<Result<Keys<TestnetV0>>> = OnceLock::new();
        let cache: &dyn Any = match N::ID {
            MainnetV0::ID => &MAIN,
            TestnetV0::ID => &TEST,
            _ => bail!("Unsupported Z network"),
        };
        cast::<OnceLock<Result<Keys<N>>>>(cache)?
            .get_or_init(|| {
                let sample = Self([Field::zero(); 15]).assignment(&Witness::empty()?)?;
                UniversalSRS::load()?.to_circuit_key(NAME, &sample)
            })
            .as_ref()
            .map_err(|e| anyhow!("Z circuit setup failed: {e}"))
    }

    pub fn prove<R: Rng + CryptoRng>(
        &self,
        input: Option<&ZInput<N>>,
        outputs: &[ZOpening<N>],
        rng: &mut R,
    ) -> Result<Proof<N>> {
        ensure!(outputs.len() <= 2, "Too many Z witnesses");
        let mut witness = Witness::empty()?;
        if let Some(input) = input {
            witness.amount = input.opening.amount;
            witness.blind = input.opening.blind;
            witness.serial_key = *input.opening.serial_key()?;
            witness.ek = *input.opening.ek;
            witness.path = input.path.clone();
        }
        for (slot, opening) in witness.outputs.iter_mut().zip(outputs) {
            *slot = (opening.owner, opening.amount, opening.blind);
        }
        let assignment = self.assignment(&witness)?;
        Self::keys()?.0.prove(NAME, VERSION, &assignment, rng)
    }

    pub fn verify(&self, proof: &Proof<N>) -> Result<()> {
        ensure!(proof.batch_sizes() == [1], "Unexpected Z proof batch");
        let inputs = std::iter::once(N::Field::one()).chain(self.0.iter().map(|v| **v)).collect_vec();
        ensure!(Self::keys()?.1.verify(NAME, VERSION, &inputs, proof), "Invalid Z proof");
        Ok(())
    }

    pub fn proof_size() -> Result<usize> {
        proof_size::<N>(&[1], VERSION, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::account::{MlDsa65SigningKey, ZAddress};

    #[test]
    fn test_z_constraints() -> Result<()> {
        type N = TestnetV0;
        let rng = &mut TestRng::fixed(230);
        let key = MlDsa65SigningKey::from_seed(&[42; 32]);
        let view = ZViewKey::generate(rng);
        let address =
            ZAddress::from_ml_dsa_65_public_key(&key.public_key(), &view.public_key(), view.serial_commitment()?)?;
        let (output, opening) = ZRecord::<N>::seal(Default::default(), &address, u64::MAX, rng)?;
        assert!(opening.nullifier().is_err());
        let opening = output.open(Default::default(), &address, &view)?;
        let zero = Field::zero();
        let mut witness = Witness::<N>::empty()?;
        let setup = ZStatement([zero; 15]).assignment(&witness)?;
        witness.outputs[0] = (opening.owner, opening.amount, opening.blind);
        let mut statement = ZStatement::new(zero, zero, KemBinding::NONE, zero, u64::MAX, 0, &[output])?;
        let deposit = statement.assignment(&witness)?;
        assert_eq!(setup.num_constraints(), deposit.num_constraints());
        assert_eq!(setup.num_public(), deposit.num_public());
        statement.0[3] -= Field::one();
        assert!(statement.assignment(&witness).is_err());
        let cm = opening.commitment()?;
        let input = ZInput::from_history(opening, &[Field::one(), cm, Field::from_u64(2)])?;
        let mut witness = Witness::empty()?;
        witness.path = input.path;
        witness.amount = input.opening.amount;
        witness.blind = input.opening.blind;
        witness.serial_key = *input.opening.serial_key()?;
        witness.ek = *input.opening.ek;
        let mut statement = ZStatement::new(
            input.root,
            input.opening.nullifier()?,
            input.opening.binding,
            input.opening.owner,
            0,
            u64::MAX,
            &[],
        )?;
        let withdrawal = statement.assignment(&witness)?;
        assert_eq!(setup.num_constraints(), withdrawal.num_constraints());
        witness.serial_key[63] ^= 1;
        assert!(statement.assignment(&witness).is_err());
        witness.serial_key[63] ^= 1;
        witness.ek[1183] ^= 1;
        assert!(statement.assignment(&witness).is_err());
        witness.ek[1183] ^= 1;
        statement.0[5] += Field::one();
        assert!(statement.assignment(&witness).is_err());
        statement.0[5] -= Field::one();
        statement.0[6] += Field::one();
        assert!(statement.assignment(&witness).is_err());
        statement.0[6] -= Field::one();
        statement.0[4] -= Field::one();
        assert!(statement.assignment(&witness).is_err());
        Ok(())
    }
}
