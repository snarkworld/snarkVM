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
use console::{
    account::{AccountNote, NoteOpening},
    network::MerklePath,
};

const EXECUTE: &str = "credits_t.aleo/execute_account";

/// The signer proves one of two account relationships without disclosing a path or selector.
pub struct AccountStatement<N: Network> {
    pub root: Field<N>,
    pub leaf: [Field<N>; 7],
    pub intent: Field<N>,
}

impl<N: Network> AccountStatement<N> {
    fn digest(&self) -> Result<Field<N>> {
        let mut fields = self.leaf.to_vec();
        fields.push(self.intent);
        N::hash_psd8(&fields)
    }

    fn synthesize<A: Aleo<Network = N>>(
        &self,
        path: &MerklePath<N, 32>,
        migrated: bool,
    ) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| {
            let root = circuit::Field::<A>::new(Mode::Public, self.root);
            let digest = circuit::Field::<A>::new(Mode::Public, self.digest()?);
            let fields = self.leaf.map(|f| circuit::Field::<A>::new(Mode::Private, f));
            let path = circuit::merkle_tree::MerklePath::<A, 32>::new(Mode::Private, path.clone());
            let migrated = circuit::Boolean::new(Mode::Private, migrated);
            A::assert(circuit::Request::verify_account_address(&root, &fields, &path, &migrated))?;
            let mut fields = fields.to_vec();
            fields.push(circuit::Field::new(Mode::Private, self.intent));
            A::assert_eq(A::hash_psd8(&fields), digest)?;
            ensure!(A::is_satisfied(), "Invalid program account witness");
            Ok(A::eject_assignment_and_reset())
        })
    }

    fn assignment(&self, path: &MerklePath<N, 32>, migrated: bool) -> Result<circuit::Assignment<N::Field>> {
        macro_rules! assign {
            ($network:ty,$aleo:ty) => {{ cast::<AccountStatement<$network>>(self)?.synthesize::<$aleo>(cast(path)?, migrated)? }};
        }
        dispatch!(N, assign)
    }

    fn keys() -> Result<&'static Keys<N>> {
        cached_keys!(N, EXECUTE, {
            let leaf = [Field::zero(); 7];
            let tree = N::merkle_tree_psd::<32>(&[leaf.to_vec()])?;
            let sample = Self { root: *tree.root(), leaf, intent: Field::zero() };
            sample.assignment(&tree.prove(0, &leaf.to_vec())?, true)?
        })
    }

    pub fn prove<R: Rng + CryptoRng>(&self, path: Option<&MerklePath<N, 32>>, rng: &mut R) -> Result<Proof<N>> {
        let assignment = match path {
            Some(path) => self.assignment(path, true)?,
            None => self.assignment(&NoteWitness::empty()?.paths[0], false)?,
        };
        Self::keys()?.0.prove(EXECUTE, VERSION, &assignment, rng)
    }

    pub fn verify(&self, proof: &Proof<N>) -> Result<()> {
        let inputs = [N::Field::one(), *self.root, *self.digest()?];
        ensure!(Self::keys()?.1.verify(EXECUTE, VERSION, &inputs, proof), "Invalid program account proof");
        Ok(())
    }
}

type ProvedDelivery<N> = (Field<N>, Record<N, Ciphertext<N>>, Proof<N>);

const DELIVERY: &str = "credits_t.aleo/deliver_record";

/// Binds a v1 credits record to the same private opening as its spendable note.
pub struct DeliveryStatement<N: Network>([Field<N>; 4]);

impl<N: Network> DeliveryStatement<N> {
    const DOMAIN: &'static str = "aleo/pq/record-view/v1";

    pub fn view_key(opening: &NoteOpening<N>, context: Field<N>) -> Result<Field<N>> {
        N::hash_psd4(&[Field::new_domain_separator(Self::DOMAIN), opening.blind, context])
    }

    fn new(
        record: &Credits<N>,
        opening: &NoteOpening<N>,
        context: Field<N>,
    ) -> Result<(Self, Record<N, Ciphertext<N>>)> {
        let rvk = Self::view_key(opening, context)?;
        let cm = record.to_commitment(&ProgramID::credits(), &"credits".parse()?, &rvk)?;
        let cipher = record.encrypt_symmetric_unchecked(&rvk)?;
        Ok((Self([opening.commitment()?, context, cm, N::hash_bhp1024(&cipher.to_bits_le())?]), cipher))
    }

    fn synthesize<A: Aleo<Network = N>>(
        &self,
        record: &Credits<N>,
        opening: &NoteOpening<N>,
    ) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| {
            let [note, context, cm, checksum] = self.0.map(|f| circuit::Field::<A>::new(Mode::Public, f));
            let record = circuit::Record::<A, circuit::Plaintext<A>>::new(Mode::Private, record.clone());
            let Some(circuit::Entry::Private(circuit::Plaintext::Literal(circuit::Literal::U64(value), _))) =
                record.data().values().next()
            else {
                bail!("Invalid credits record")
            };
            A::assert(record.version().is_equal(&circuit::U8::one()))?;
            let blind = circuit::Field::new(Mode::Private, opening.blind);
            let [a, b, c, d, e] = opening.keys.map(|f| circuit::Field::new(Mode::Private, f));
            let domain = |name| circuit::Field::constant(Field::new_domain_separator(name));
            A::assert_eq(
                note,
                A::hash_psd8(&[
                    domain(NoteOpening::<N>::NOTE_DOMAIN),
                    record.owner().to_field(),
                    a,
                    b,
                    c,
                    d,
                    e,
                    value.to_field(),
                    blind.clone(),
                ]),
            )?;
            let rvk = A::hash_psd4(&[domain(Self::DOMAIN), blind, context]);
            let program = circuit::ProgramID::constant(ProgramID::credits());
            let name = circuit::Identifier::constant(Identifier::from_str("credits")?);
            A::assert_eq(cm, record.to_commitment(&program, &name, &rvk))?;
            let cipher = record.encrypt_symmetric_unchecked(rvk);
            A::assert_eq(checksum, A::hash_bhp1024(&cipher.to_bits_le()))?;
            ensure!(A::is_satisfied(), "Invalid encrypted record delivery");
            Ok(A::eject_assignment_and_reset())
        })
    }

    fn assignment(&self, record: &Credits<N>, opening: &NoteOpening<N>) -> Result<circuit::Assignment<N::Field>> {
        macro_rules! assign {
            ($network:ty,$aleo:ty) => {{ cast::<DeliveryStatement<$network>>(self)?.synthesize::<$aleo>(cast(record)?, cast(opening)?)? }};
        }
        dispatch!(N, assign)
    }

    fn keys() -> Result<&'static Keys<N>> {
        cached_keys!(N, DELIVERY, {
            let owner = Address::try_from(&PrivateKey::<N>::try_from(Field::one())?)?;
            let opening = NoteOpening { owner, amount: 1, blind: Field::one(), keys: [Field::one(); 5] };
            let record = credits(owner, 1, Scalar::one())?;
            Self::new(&record, &opening, Field::one())?.0.assignment(&record, &opening)?
        })
    }

    pub fn prove<R: Rng + CryptoRng>(
        opening: &NoteOpening<N>,
        context: Field<N>,
        rng: &mut R,
    ) -> Result<ProvedDelivery<N>> {
        let record = credits(opening.owner, opening.amount, Scalar::rand(rng))?;
        let (statement, cipher) = Self::new(&record, opening, context)?;
        let assignment = statement.assignment(&record, opening)?;
        Ok((statement.0[2], cipher, Self::keys()?.0.prove(DELIVERY, VERSION, &assignment, rng)?))
    }

    pub fn verify(
        note: &AccountNote<N>,
        cm: Field<N>,
        cipher: &Record<N, Ciphertext<N>>,
        proof: &Proof<N>,
    ) -> Result<()> {
        let inputs =
            [N::Field::one(), *note.commitment, *note.context()?, *cm, *N::hash_bhp1024(&cipher.to_bits_le())?];
        ensure!(Self::keys()?.1.verify(DELIVERY, VERSION, &inputs, proof), "Invalid record delivery proof");
        Ok(())
    }
}

const NOTES: &str = "credits_t.aleo/transfer_notes";

/// Public statement for one account input and up to two encrypted outputs.
pub struct NoteStatement<N: Network> {
    public: [Field<N>; 11],
    payer: [Field<N>; 7],
}

struct NoteWitness<N: Network> {
    input: (u64, Field<N>),
    outputs: [([Field<N>; 6], u64, Field<N>); 2],
    paths: [MerklePath<N, 32>; 3],
    migrated: [bool; 3],
}

impl<N: Network> NoteWitness<N> {
    fn empty() -> Result<Self> {
        let leaf = vec![Field::zero(); 7];
        let tree = N::merkle_tree_psd::<32>(std::slice::from_ref(&leaf))?;
        let path = tree.prove(0, &leaf)?;
        Ok(Self {
            input: (0, Field::zero()),
            outputs: [([Field::zero(); 6], 0, Field::zero()); 2],
            paths: [path.clone(), path.clone(), path],
            migrated: [false; 3],
        })
    }
}

impl<N: Network> NoteStatement<N> {
    pub fn new(
        root: Field<N>,
        payer: [Field<N>; 7],
        input: Field<N>,
        deposit: u64,
        withdrawal: u64,
        outputs: &[AccountNote<N>],
    ) -> Result<Self> {
        ensure!(outputs.len() <= 2, "Too many note outputs");
        let mut public = [Field::zero(); 11];
        public[..5].copy_from_slice(&[
            root,
            N::hash_psd8(&payer)?,
            input,
            Field::from_u64(deposit),
            Field::from_u64(withdrawal),
        ]);
        for (slot, output) in public[5..].chunks_exact_mut(3).zip(outputs) {
            ensure!(!output.commitment.is_zero(), "Missing note commitment");
            slot.copy_from_slice(&[output.commitment, output.encrypted, output.context()?]);
        }
        Ok(Self { public, payer })
    }

    fn synthesize<A: Aleo<Network = N>>(&self, witness: &NoteWitness<N>) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| {
            let public = self.public.map(|f| circuit::Field::<A>::new(Mode::Public, f));
            let private = |f| circuit::Field::<A>::new(Mode::Private, f);
            let amount = |v| circuit::U64::<A>::new(Mode::Private, U64::new(v)).to_field();
            let domain = |name| circuit::Field::<A>::constant(Field::new_domain_separator(name));
            let authorized = |leaf: &[circuit::Field<A>; 7], index: usize| {
                let path = circuit::merkle_tree::MerklePath::<A, 32>::new(Mode::Private, witness.paths[index].clone());
                let migrated = circuit::Boolean::new(Mode::Private, witness.migrated[index]);
                circuit::Request::verify_account_address(&public[0], leaf, &path, &migrated)
            };
            let commitment = |account: &[circuit::Field<A>], value, blind| {
                let mut fields = vec![domain(NoteOpening::<N>::NOTE_DOMAIN)];
                fields.extend_from_slice(account);
                fields.extend([value, blind]);
                A::hash_psd8(&fields)
            };
            let payer = self.payer.map(private);
            A::assert_eq(A::hash_psd8(&payer), &public[1])?;
            A::assert(authorized(&payer, 0))?;
            let input = amount(witness.input.0);
            let empty = public[2].is_zero();
            A::assert_eq(input.is_zero(), empty.clone())?;
            let cm = commitment(&payer[1..], input.clone(), private(witness.input.1));
            A::assert_eq(&public[2], circuit::Field::ternary(&empty, &circuit::Field::zero(), &cm))?;
            let mut total = public[4].clone();
            for (index, slot) in public[5..].chunks_exact(3).enumerate() {
                let (account, value, blind) = witness.outputs[index];
                let account = account.map(private);
                let value = amount(value);
                let blind = private(blind);
                let active = !slot[0].is_zero();
                A::assert_eq(!value.is_zero(), active.clone())?;
                A::assert(active.clone() | slot[2].is_zero())?;
                let leaf = std::array::from_fn(|i| if i == 0 { payer[0].clone() } else { account[i - 1].clone() });
                A::assert(authorized(&leaf, index + 1) | !&active)?;
                let cm = commitment(&account, value.clone(), blind.clone());
                let mask = A::hash_psd4(&[domain(NoteOpening::<N>::MASK_DOMAIN), blind, slot[2].clone()]);
                A::assert_eq(&slot[0], circuit::Field::ternary(&active, &cm, &circuit::Field::zero()))?;
                A::assert_eq(&slot[1], circuit::Field::ternary(&active, &(&value + mask), &circuit::Field::zero()))?;
                total += value;
            }
            A::assert_eq(input + &public[3], total)?;
            ensure!(A::is_satisfied(), "Invalid encrypted credits witness");
            Ok(A::eject_assignment_and_reset())
        })
    }

    fn assignment(&self, witness: &NoteWitness<N>) -> Result<circuit::Assignment<N::Field>> {
        macro_rules! assign {
            ($network:ty,$aleo:ty) => {{ cast::<NoteStatement<$network>>(self)?.synthesize::<$aleo>(cast(witness)?)? }};
        }
        dispatch!(N, assign)
    }

    fn keys() -> Result<&'static Keys<N>> {
        cached_keys!(N, NOTES, {
            let mut payer = [Field::zero(); 7];
            payer[1] = N::hash_to_group_psd8(&payer[2..])?.to_x_coordinate();
            let sample = Self::new(Field::zero(), payer, Field::zero(), 0, 0, &[])?;
            sample.assignment(&NoteWitness::empty()?)?
        })
    }

    pub fn prove<R: Rng + CryptoRng>(
        &self,
        sender: Option<&MerklePath<N, 32>>,
        input: Option<&NoteOpening<N>>,
        outputs: &[(NoteOpening<N>, Option<&MerklePath<N, 32>>)],
        rng: &mut R,
    ) -> Result<Proof<N>> {
        ensure!(outputs.len() <= 2, "Too many note openings");
        let mut witness = NoteWitness::empty()?;
        if let Some(path) = sender {
            witness.paths[0] = path.clone();
            witness.migrated[0] = true;
        }
        if let Some(input) = input {
            witness.input = (input.amount, input.blind);
        }
        for (index, (opening, path)) in outputs.iter().enumerate() {
            let [a, b, c, d, e] = opening.keys;
            witness.outputs[index] = ([opening.owner.to_field()?, a, b, c, d, e], opening.amount, opening.blind);
            if let Some(path) = path {
                witness.paths[index + 1] = (*path).clone();
                witness.migrated[index + 1] = true;
            }
        }
        let assignment = self.assignment(&witness)?;
        Self::keys()?.0.prove(NOTES, VERSION, &assignment, rng)
    }

    pub fn verify(&self, proof: &Proof<N>) -> Result<()> {
        let inputs = std::iter::once(N::Field::one()).chain(self.public.iter().map(|f| **f)).collect_vec();
        ensure!(Self::keys()?.1.verify(NOTES, VERSION, &inputs, proof), "Invalid encrypted credits proof");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::account::{AliasRegistry, MlDsa65SigningKey, RecordDecryptionKey, TAddress};

    #[test]
    fn delivery_matches_native_record_encryption() -> Result<()> {
        fn check<N: Network>() -> Result<u64> {
            let rng = &mut TestRng::fixed(743);
            let signer = TAddress::from_ml_dsa_65_public_key(&MlDsa65SigningKey::generate(rng).public_key())?;
            let destination = RecordDecryptionKey::generate(rng).destination(signer)?;
            let genesis = Default::default();
            let owner = destination.account_address::<N>(genesis)?;
            let (note, opening) = AccountNote::seal(genesis, owner, &destination, 1234, rng)?;
            let record = credits(owner, 1234, Scalar::rand(rng))?;
            let context = note.context()?;
            let (statement, cipher) = DeliveryStatement::new(&record, &opening, context)?;
            let assignment = statement.assignment(&record, &opening)?;
            assert_eq!(assignment.num_public(), 5);
            let rvk = DeliveryStatement::view_key(&opening, context)?;
            assert_eq!(record, cipher.decrypt_symmetric_unchecked(&rvk)?);
            for i in 0..4 {
                let mut wrong = DeliveryStatement(statement.0);
                wrong.0[i] += Field::one();
                assert!(wrong.assignment(&record, &opening).is_err());
            }
            let wrong = credits(owner, 1235, Scalar::rand(rng))?;
            assert!(statement.assignment(&wrong, &opening).is_err());
            Ok(assignment.num_constraints())
        }
        assert_eq!(check::<MainnetV0>()?, check::<TestnetV0>()?);
        Ok(())
    }

    #[test]
    fn account_preamble_checks_both_routes() -> Result<()> {
        fn check<N: Network>() -> Result<u64> {
            let genesis = Default::default();
            let destination = console::account::AccountKeys::from_seed(&[31; 64]).destination()?;
            let owner = Address::<N>::try_from(&PrivateKey::try_from(Field::one())?)?;
            let leaf = AliasRegistry::<N>::migration_leaf(
                genesis,
                owner,
                destination.signing_identity(),
                destination.sharing_digest(),
            )?;
            let tree = N::merkle_tree_psd::<32>(std::slice::from_ref(&leaf))?;
            let path = tree.prove(0, &leaf)?;
            let mut claim = AccountStatement {
                root: *tree.root(),
                leaf: leaf.try_into().map_err(|_| anyhow!("Invalid leaf"))?,
                intent: Field::one(),
            };
            let migrated = claim.assignment(&path, true)?;
            assert_eq!(migrated.num_public(), 3);
            assert!(claim.assignment(&path, false).is_err());
            claim.root += Field::one();
            assert!(claim.assignment(&path, true).is_err());
            claim.leaf[1] = destination.account_address::<N>(genesis)?.to_field()?;
            assert!(claim.assignment(&path, true).is_err());
            assert_eq!(claim.assignment(&path, false)?.num_constraints(), migrated.num_constraints());
            for index in 2..claim.leaf.len() {
                claim.leaf[index] += Field::one();
                assert!(claim.assignment(&path, false).is_err());
                claim.leaf[index] -= Field::one();
            }
            Ok(migrated.num_constraints())
        }
        assert_eq!(check::<MainnetV0>()?, check::<TestnetV0>()?);
        Ok(())
    }

    #[test]
    fn note_circuit_binds_account_ciphertext_and_amount() -> Result<()> {
        fn check<N: Network>() -> Result<u64> {
            let rng = &mut TestRng::fixed(332);
            let genesis = Default::default();
            let signer = TAddress::from_ml_dsa_65_public_key(&MlDsa65SigningKey::generate(rng).public_key())?;
            let destination = RecordDecryptionKey::generate(rng).destination(signer)?;
            let owner = destination.account_address::<N>(genesis)?;
            let recipient = Address::<N>::try_from(&PrivateKey::new(rng)?)?;
            let leaf = AliasRegistry::<N>::migration_leaf(genesis, recipient, signer, destination.sharing_digest())?;
            let tree = N::merkle_tree_psd::<32>(std::slice::from_ref(&leaf))?;
            let (note, opening) = AccountNote::seal(genesis, recipient, &destination, 80, rng)?;
            let mut payer: [Field<N>; 7] = leaf.as_slice().try_into()?;
            payer[1] = owner.to_field()?;
            let statement = NoteStatement::new(*tree.root(), payer, Field::zero(), 80, 0, &[note])?;
            let mut witness = NoteWitness::empty()?;
            witness.outputs[0] = (leaf[1..].try_into()?, 80, opening.blind);
            witness.paths[1] = tree.prove(0, &leaf)?;
            witness.migrated[1] = true;
            let assignment = statement.assignment(&witness)?;
            assert_eq!(assignment.num_public(), 12);
            for index in 0..11 {
                let mut bad = NoteStatement { public: statement.public, payer };
                bad.public[index] += Field::one();
                assert!(bad.assignment(&witness).is_err(), "Unbound note input {index}");
            }
            witness.migrated[1] = false;
            assert!(statement.assignment(&witness).is_err());
            witness.migrated[1] = true;
            witness.outputs[0].0[0] = owner.to_field()?;
            assert!(statement.assignment(&witness).is_err());
            Ok(assignment.num_constraints())
        }
        assert_eq!(check::<MainnetV0>()?, check::<TestnetV0>()?);
        Ok(())
    }
}
