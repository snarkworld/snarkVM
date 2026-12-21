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
use circuit::{
    Aleo,
    Inject,
    Mode,
    environment::prelude::{One as _, ToBits as _, ToField as _, Zero as _},
};
use console::{
    account::{GraphKey, PrivateKey, Signature, ViewKey},
    program::{Ciphertext, Entry, Identifier, Literal, Owner, Plaintext, ProgramID, Record, StatePath},
    types::{Address, Field, Scalar, U8, U64},
};
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use std::any::Any;

const PROTECT: &str = "credits_t.aleo/protect_record";
const PAY: &str = "credits_t.aleo/transfer_private_alias";
const VERSION: VarunaVersion = VarunaVersion::V3;
type Keys<N> = (ProvingKey<N>, VerifyingKey<N>);
type Credits<N> = Record<N, Plaintext<N>>;
type EncryptedOutput<N> = (Field<N>, Record<N, Ciphertext<N>>, Field<N>);

fn cast<T: Any>(value: &dyn Any) -> Result<&T> {
    value.downcast_ref().ok_or_else(|| anyhow!("Invalid alias record network"))
}

macro_rules! dispatch {
    ($n:ident,$assign:ident) => {{
        let result: Box<dyn Any> = match $n::ID {
            MainnetV0::ID => Box::new($assign!(MainnetV0, circuit::AleoV0)),
            TestnetV0::ID => Box::new($assign!(TestnetV0, circuit::AleoTestnetV0)),
            _ => bail!("Unsupported alias record network"),
        };
        result.downcast::<circuit::Assignment<$n::Field>>().map(|a| *a).map_err(|_| anyhow!("Invalid assignment field"))
    }};
}

macro_rules! cached_keys {
    ($n:ident,$name:ident,$assignment:block) => {{
        static MAIN: OnceLock<Result<Keys<MainnetV0>>> = OnceLock::new();
        static TEST: OnceLock<Result<Keys<TestnetV0>>> = OnceLock::new();
        let cache: &dyn Any = match $n::ID {
            MainnetV0::ID => &MAIN,
            TestnetV0::ID => &TEST,
            _ => bail!("Unsupported alias record network"),
        };
        cast::<OnceLock<Result<Keys<$n>>>>(cache)?
            .get_or_init(|| {
                let assignment = $assignment;
                UniversalSRS::load()?.to_circuit_key($name, &assignment)
            })
            .as_ref()
            .map_err(|e| anyhow!("Record circuit setup: {e}"))
    }};
}

const MIGRATE: &str = "credits_t.aleo/migrate_account";

/// The public intent includes both key commitments, the original address, chain, expiry and fee.
pub struct MigrationStatement<N: Network> {
    pub owner: Address<N>,
    pub intent: Field<N>,
}

impl<N: Network> MigrationStatement<N> {
    fn domains() -> [Field<N>; 2] {
        ["aleo.migrate.signer.v1", "aleo.migrate.sharing.v1"].map(Field::new_domain_separator)
    }

    fn signatures<R: Rng + CryptoRng>(&self, old: &PrivateKey<N>, rng: &mut R) -> Result<[Signature<N>; 2]> {
        ensure!(Address::try_from(old)? == self.owner, "Incorrect migration owner");
        let [signing, sharing] = Self::domains();
        Ok([old.sign(&[signing, self.intent], rng)?, old.sign(&[sharing, self.intent], rng)?])
    }

    fn synthesize<A: Aleo<Network = N>>(
        &self,
        signatures: &[Signature<N>; 2],
    ) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| {
            let owner = circuit::Field::<A>::new(Mode::Public, self.owner.to_field()?);
            let intent = circuit::Field::<A>::new(Mode::Public, self.intent);
            let address = circuit::Address::<A>::new(Mode::Private, self.owner);
            A::assert_eq(address.to_field(), owner)?;
            for (signature, domain) in signatures.iter().zip_eq(Self::domains()) {
                let signature = circuit::Signature::<A>::new(Mode::Private, *signature);
                A::assert(signature.verify(&address, &[circuit::Field::constant(domain), intent.clone()]))?;
            }
            ensure!(A::is_satisfied(), "Invalid migration authorization");
            Ok(A::eject_assignment_and_reset())
        })
    }

    fn assignment(&self, signatures: &[Signature<N>; 2]) -> Result<circuit::Assignment<N::Field>> {
        macro_rules! assign {
            ($network:ty,$aleo:ty) => {{ cast::<MigrationStatement<$network>>(self)?.synthesize::<$aleo>(cast(signatures)?)? }};
        }
        dispatch!(N, assign)
    }

    fn keys() -> Result<&'static Keys<N>> {
        cached_keys!(N, MIGRATE, {
            // Only circuit setup uses this public, deterministic example.
            let key = PrivateKey::<N>::try_from(Field::one())?;
            let example = Self { owner: Address::try_from(&key)?, intent: Field::one() };
            example.assignment(&example.signatures(&key, &mut snarkvm_utilities::FixedRng::new([1; 32]))?)?
        })
    }

    pub fn prove<R: Rng + CryptoRng>(&self, old: &PrivateKey<N>, rng: &mut R) -> Result<Proof<N>> {
        let assignment = self.assignment(&self.signatures(old, rng)?)?;
        Self::keys()?.0.prove(MIGRATE, VERSION, &assignment, rng)
    }

    pub fn verify(&self, proof: &Proof<N>) -> Result<()> {
        let inputs = [N::Field::one(), *self.owner.to_field()?, *self.intent];
        ensure!(Self::keys()?.1.verify(MIGRATE, VERSION, &inputs, proof), "Invalid account migration proof");
        Ok(())
    }
}

const HISTORICAL: &str = "credits_t.aleo/historical_record";
const LEGACY_SIGNER: &str = "credits_t.aleo/legacy_signer";

/// Wallet-only proof material for one original program record. The opening includes the record view key.
pub struct HistoricalRecord<N: Network> {
    input: console::program::InputID<N>,
    proof: Proof<N>,
}

impl<N: Network> HistoricalRecord<N> {
    fn seal(old: &PrivateKey<N>, cm: Field<N>) -> Result<Field<N>> {
        let owner = Address::try_from(old)?;
        let serial = Record::<N, Plaintext<N>>::serial_number(*old, cm)?;
        let tag = Record::<N, Plaintext<N>>::tag(GraphKey::try_from(ViewKey::try_from(old)?)?.sk_tag(), cm)?;
        Self::digest(owner, cm, serial, tag)
    }

    fn digest(owner: Address<N>, cm: Field<N>, serial: Field<N>, tag: Field<N>) -> Result<Field<N>> {
        N::hash_psd8(&[Field::new_domain_separator("aleo/pq/historical/v1"), owner.to_field()?, cm, serial, tag])
    }

    fn synthesize<A: Aleo<Network = N>>(
        old: &PrivateKey<N>,
        cm: Field<N>,
        seal: Field<N>,
    ) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| {
            let seal = circuit::Field::<A>::new(Mode::Public, seal);
            let cm = circuit::Field::new(Mode::Private, cm);
            let seed = circuit::Field::new(Mode::Private, old.seed());
            let key = circuit::PrivateKey::<A>::from_seed(&seed);
            let view = key.to_view_key();
            let gamma = A::hash_to_group_psd2(&[A::serial_number_domain(), cm.clone()]) * key.sk_sig();
            let serial = circuit::Record::<A, circuit::Plaintext<A>>::serial_number_from_gamma(&gamma, cm.clone());
            let sk_tag = A::hash_psd4(&[A::graph_key_domain(), view.to_field(), circuit::Field::zero()]);
            let tag = A::hash_psd2(&[sk_tag, cm.clone()]);
            let domain = circuit::Field::constant(Field::new_domain_separator("aleo/pq/historical/v1"));
            A::assert_eq(A::hash_psd8(&[domain, view.to_address().to_field(), cm, serial, tag]), seal)?;
            ensure!(A::is_satisfied(), "Historical record proof mismatch");
            Ok(A::eject_assignment_and_reset())
        })
    }

    fn assignment(old: &PrivateKey<N>, cm: Field<N>, seal: Field<N>) -> Result<circuit::Assignment<N::Field>> {
        macro_rules! assign {
            ($network:ty,$aleo:ty) => {{ HistoricalRecord::<$network>::synthesize::<$aleo>(cast(old)?, *cast(&cm)?, *cast(&seal)?)? }};
        }
        dispatch!(N, assign)
    }

    fn keys() -> Result<&'static Keys<N>> {
        cached_keys!(N, HISTORICAL, {
            let key = PrivateKey::<N>::try_from(Field::one())?;
            Self::assignment(&key, Field::one(), Self::seal(&key, Field::one())?)?
        })
    }

    /// Creates an offline certificate. Ledger inclusion and the new owner's authorization are checked at spend time.
    pub fn prepare<R: Rng + CryptoRng>(
        old: &PrivateKey<N>,
        program: ProgramID<N>,
        name: Identifier<N>,
        record: &Record<N, Plaintext<N>>,
        rng: &mut R,
    ) -> Result<Self> {
        ensure!(
            N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some() && record.version().is_one(),
            "Expected a development v1 record"
        );
        let view = ViewKey::try_from(old)?;
        let input = console::program::InputID::record(
            &program,
            &name,
            &console::program::Value::Record(record.clone()),
            &view.to_address(),
            &view,
            &old.sk_sig(),
            GraphKey::try_from(view)?.sk_tag(),
        )?;
        let console::program::InputID::Record(cm, ..) = input else { bail!("Expected record input") };
        let assignment = Self::assignment(old, cm, Self::seal(old, cm)?)?;
        let proof = Self::keys()?.0.prove(HISTORICAL, VERSION, &assignment, rng)?;
        Ok(Self { input, proof })
    }

    /// Checks that a wallet backup matches the plaintext, program, record name and owner.
    pub fn open(
        &self,
        owner: Address<N>,
        program: &ProgramID<N>,
        name: &Identifier<N>,
        record: &Record<N, Plaintext<N>>,
    ) -> Result<(console::program::InputID<N>, Field<N>, Proof<N>)> {
        let console::program::InputID::Record(cm, _, view, serial, tag) = self.input else {
            bail!("Expected record input")
        };
        ensure!(
            **record.owner() == owner && record.version().is_one() && record.to_commitment(program, name, &view)? == cm,
            "Incorrect historical record"
        );
        let seal = Self::digest(owner, cm, serial, tag)?;
        Self::verify(seal, &self.proof)?;
        Ok((self.input, seal, self.proof.clone()))
    }

    pub fn verify(seal: Field<N>, proof: &Proof<N>) -> Result<()> {
        ensure!(
            !seal.is_zero() && Self::keys()?.1.verify(HISTORICAL, VERSION, &[N::Field::one(), *seal], proof),
            "Invalid historical record certificate"
        );
        Ok(())
    }
}

impl<N: Network> ToBytes for HistoricalRecord<N> {
    fn write_le<W: Write>(&self, mut w: W) -> IoResult<()> {
        self.input.write_le(&mut w)?;
        self.proof.write_le(w)
    }
}

impl<N: Network> FromBytes for HistoricalRecord<N> {
    fn read_le<R: Read>(mut r: R) -> IoResult<Self> {
        let input = console::program::InputID::read_le(&mut r)?;
        if !matches!(input, console::program::InputID::Record(..)) {
            return Err(error("Expected historical record input"));
        }
        Ok(Self { input, proof: Proof::read_authorization(r)? })
    }
}

/// Proves which registry key corresponds to a legacy root request without revealing its transition view key.
#[derive(Clone, PartialEq, Eq)]
pub struct LegacySigner<N: Network> {
    pub identity: Field<N>,
    pub proof: Proof<N>,
}

impl<N: Network> ToBytes for LegacySigner<N> {
    fn write_le<W: Write>(&self, mut w: W) -> IoResult<()> {
        self.identity.write_le(&mut w)?;
        self.proof.write_le(w)
    }
}

impl<N: Network> FromBytes for LegacySigner<N> {
    fn read_le<R: Read>(mut r: R) -> IoResult<Self> {
        let identity = Field::read_le(&mut r)?;
        let proof = Proof::read_authorization(r)?;
        Ok(Self { identity, proof })
    }
}

impl<N: Network> LegacySigner<N> {
    const DOMAIN: &'static str = "aleo/pq/retired/v1";

    pub fn identity(owner: Address<N>) -> Result<Field<N>> {
        N::hash_psd2(&[Field::new_domain_separator(Self::DOMAIN), owner.to_field()?])
    }

    fn synthesize<A: Aleo<Network = N>>(
        owner: Address<N>,
        tvk: Field<N>,
        fields: [Field<N>; 3],
    ) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| {
            let [id, tcm, scm] = fields.map(|f| circuit::Field::<A>::new(Mode::Public, f));
            let owner = circuit::Field::new(Mode::Private, owner.to_field()?);
            let tvk = circuit::Field::new(Mode::Private, tvk);
            let domain = circuit::Field::constant(Field::new_domain_separator(Self::DOMAIN));
            A::assert_eq(A::hash_psd2(&[domain, owner.clone()]), id)?;
            A::assert_eq(A::hash_psd2(std::slice::from_ref(&tvk)), tcm)?;
            A::assert_eq(A::hash_psd2(&[owner, tvk]), scm)?;
            ensure!(A::is_satisfied(), "Legacy signer commitment mismatch");
            Ok(A::eject_assignment_and_reset())
        })
    }

    fn assignment(owner: Address<N>, tvk: Field<N>, fields: [Field<N>; 3]) -> Result<circuit::Assignment<N::Field>> {
        macro_rules! assign {
            ($network:ty,$aleo:ty) => {{ LegacySigner::<$network>::synthesize::<$aleo>(*cast(&owner)?, *cast(&tvk)?, *cast(&fields)?)? }};
        }
        dispatch!(N, assign)
    }

    fn keys() -> Result<&'static Keys<N>> {
        cached_keys!(N, LEGACY_SIGNER, {
            let owner = Address::try_from(&PrivateKey::<N>::try_from(Field::one())?)?;
            let tvk = Field::one();
            Self::assignment(owner, tvk, [
                Self::identity(owner)?,
                N::hash_psd2(&[tvk])?,
                N::hash_psd2(&[owner.to_field()?, tvk])?,
            ])?
        })
    }

    pub fn prove<R: Rng + CryptoRng>(request: &console::program::Request<N>, rng: &mut R) -> Result<Self> {
        let identity = Self::identity(*request.signer())?;
        let assignment =
            Self::assignment(*request.signer(), *request.tvk(), [identity, *request.tcm(), *request.scm()])?;
        Ok(Self { identity, proof: Self::keys()?.0.prove(LEGACY_SIGNER, VERSION, &assignment, rng)? })
    }

    pub fn verify(&self, tcm: Field<N>, scm: Field<N>) -> Result<()> {
        let inputs = [N::Field::one(), *self.identity, *tcm, *scm];
        ensure!(Self::keys()?.1.verify(LEGACY_SIGNER, VERSION, &inputs, &self.proof), "Invalid legacy signer binding");
        Ok(())
    }
}

mod notes;
pub use notes::{AccountStatement, DeliveryStatement, NoteStatement};

fn credits<N: Network>(owner: Address<N>, amount: u64, randomizer: Scalar<N>) -> Result<Credits<N>> {
    let data =
        [("microcredits".parse::<Identifier<N>>()?, Entry::Private(Plaintext::from(Literal::U64(U64::new(amount)))))];
    Credits::from_plaintext(
        Owner::Private(Plaintext::from(Literal::Address(owner))),
        data.into_iter().collect(),
        N::g_scalar_multiply(&randomizer),
        U8::new(1),
    )
}

/// Secret wallet material for one protected credits record. It contains no account signing key.
pub struct RecordOpening<N: Network> {
    pub owner: Address<N>,
    pub serial: Field<N>,
    pub tag: Field<N>,
    amount: u64,
    blind: Field<N>,
}

impl<N: Network> RecordOpening<N> {
    pub fn lock(serial: Field<N>) -> Result<Field<N>> {
        N::hash_psd2(&[N::serial_number_domain(), serial])
    }

    pub fn seal(&self) -> Result<Field<N>> {
        N::hash_psd8(&[self.owner.to_field()?, self.serial, self.tag, Field::from_u64(self.amount), self.blind])
    }

    /// Restores the opening from the original wallet and its unchanged plaintext record.
    pub fn recover(key: &PrivateKey<N>, record: &Credits<N>) -> Result<(Field<N>, Self)> {
        Self::open(ViewKey::try_from(key)?, record, |cm| Credits::serial_number(*key, cm))
    }

    /// Reconstructs the wallet opening with the saved serial instead of the signing key.
    pub fn restore(view: ViewKey<N>, record: &Credits<N>, serial: Field<N>) -> Result<Self> {
        Ok(Self::open(view, record, |_| Ok(serial))?.1)
    }

    fn open(
        view: ViewKey<N>,
        record: &Credits<N>,
        serial_for: impl FnOnce(Field<N>) -> Result<Field<N>>,
    ) -> Result<(Field<N>, Self)> {
        let owner = view.to_address();
        ensure!(
            matches!(record.owner(), Owner::Private(Plaintext::Literal(Literal::Address(address), _)) if *address == owner)
                && **record.version() == 1,
            "Expected the owner's hiding credits record"
        );
        let Some(Entry::Private(Plaintext::Literal(Literal::U64(amount), _))) =
            record.data().get(&"microcredits".parse::<Identifier<N>>()?)
        else {
            bail!("Expected private microcredits")
        };
        ensure!(record.data().len() == 1, "Unexpected record fields");
        let blind = (*record.nonce() * *view).to_x_coordinate();
        let cm = record.to_commitment(&ProgramID::credits(), &"credits".parse()?, &blind)?;
        Ok((cm, Self {
            owner,
            serial: serial_for(cm)?,
            tag: Credits::tag(GraphKey::try_from(view)?.sk_tag(), cm)?,
            amount: **amount,
            blind,
        }))
    }

    fn synthesize<A: Aleo<Network = N>>(
        key: &PrivateKey<N>,
        record: &Credits<N>,
        path: &StatePath<N>,
    ) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| {
            let (_, opening) = Self::recover(key, record)?;
            let path = circuit::StatePath::<A>::new(Mode::Private, path.clone());
            let owner = circuit::Field::<A>::new(Mode::Public, opening.owner.to_field()?);
            let lock = circuit::Field::<A>::new(Mode::Public, Self::lock(opening.serial)?);
            let seal = circuit::Field::<A>::new(Mode::Public, opening.seal()?);
            let key = circuit::PrivateKey::<A>::new(Mode::Private, *key);
            let view = key.to_view_key();
            let input = circuit::Record::<A, circuit::Plaintext<A>>::new(Mode::Private, record.clone());
            A::assert_eq(view.to_address().to_field(), &owner)?;
            A::assert_eq(input.owner().to_field(), &owner)?;
            A::assert(input.version().is_equal(&circuit::U8::one()))?;
            let blind = (input.nonce() * &*view).to_x_coordinate();
            let program = circuit::ProgramID::constant(ProgramID::credits());
            let name = circuit::Identifier::constant(Identifier::from_str("credits")?);
            let cm = input.to_commitment(&program, &name, &blind);
            A::assert_eq(path.transition_leaf().id(), &cm)?;
            A::assert(path.verify(&circuit::Boolean::constant(true), &circuit::Field::zero()))?;
            let gamma = A::hash_to_group_psd2(&[A::serial_number_domain(), cm.clone()]) * key.sk_sig();
            let serial = circuit::Record::<A, circuit::Plaintext<A>>::serial_number_from_gamma(&gamma, cm.clone());
            let sk_tag = A::hash_psd4(&[A::graph_key_domain(), view.to_field(), circuit::Field::zero()]);
            let tag = A::hash_psd2(&[sk_tag, cm]);
            A::assert_eq(A::hash_psd2(&[A::serial_number_domain(), serial.clone()]), lock)?;
            let Some(circuit::Entry::Private(circuit::Plaintext::Literal(circuit::Literal::U64(amount), _))) =
                input.data().values().next()
            else {
                bail!("Invalid credits input")
            };
            A::assert_eq(A::hash_psd8(&[owner, serial, tag, amount.to_field(), blind]), seal)?;
            ensure!(A::is_satisfied(), "Invalid record witness");
            Ok(A::eject_assignment_and_reset())
        })
    }

    fn assignment(
        key: &PrivateKey<N>,
        record: &Credits<N>,
        path: &StatePath<N>,
    ) -> Result<circuit::Assignment<N::Field>> {
        macro_rules! assign {
            ($network:ty,$aleo:ty) => {{ RecordOpening::<$network>::synthesize::<$aleo>(cast(key)?, cast(record)?, cast(path)?)? }};
        }
        dispatch!(N, assign)
    }

    fn keys() -> Result<&'static Keys<N>> {
        cached_keys!(N, PROTECT, {
            let key = PrivateKey::<N>::try_from(Field::one())?;
            let record = credits(Address::try_from(&key)?, 1, Scalar::one())?;
            let (cm, _) = Self::recover(&key, &record)?;
            let path = StatePath::single_record(cm, Field::zero(), Default::default())?;
            Self::assignment(&key, &record, &path)?
        })
    }

    pub fn protect<R: Rng + CryptoRng>(
        key: &PrivateKey<N>,
        record: &Credits<N>,
        path: &StatePath<N>,
        rng: &mut R,
    ) -> Result<(Self, Proof<N>)> {
        let (cm, opening) = Self::recover(key, record)?;
        ensure!(*path.transition_leaf().id() == *cm, "Incorrect input commitment");
        path.verify(true, Field::zero())?;
        let assignment = Self::assignment(key, record, path)?;
        Ok((opening, Self::keys()?.0.prove(PROTECT, VERSION, &assignment, rng)?))
    }

    pub fn verify(
        root: N::StateRoot,
        owner: Address<N>,
        lock: Field<N>,
        seal: Field<N>,
        proof: &Proof<N>,
    ) -> Result<()> {
        let inputs = [N::Field::one(), **root, *owner.to_field()?, *lock, *seal];
        ensure!(Self::keys()?.1.verify(PROTECT, VERSION, &inputs, proof), "Invalid record protection proof");
        Ok(())
    }
}

/// Public output commitments, ciphertext checksums and encrypted sender identifiers.
pub struct RecordPayment<N: Network> {
    pub outputs: [EncryptedOutput<N>; 2],
}

impl<N: Network> RecordPayment<N> {
    fn synthesize<A: Aleo<Network = N>>(
        opening: &RecordOpening<N>,
        records: &[Credits<N>; 2],
        coins: &[Scalar<N>; 2],
    ) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| {
            let owner = circuit::Field::<A>::new(Mode::Public, opening.owner.to_field()?);
            let serial = circuit::Field::<A>::new(Mode::Public, opening.serial);
            let tag = circuit::Field::<A>::new(Mode::Public, opening.tag);
            let seal = circuit::Field::<A>::new(Mode::Public, opening.seal()?);
            let blind = circuit::Field::<A>::new(Mode::Private, opening.blind);
            let amount = circuit::U64::<A>::new(Mode::Private, U64::new(opening.amount));
            A::assert_eq(A::hash_psd8(&[owner.clone(), serial, tag, amount.to_field(), blind]), seal)?;
            let program = circuit::ProgramID::constant(ProgramID::credits());
            let name = circuit::Identifier::constant(Identifier::from_str("credits")?);
            let mut total = circuit::Field::zero();
            for (index, (output, coin)) in records.iter().zip_eq(coins).enumerate() {
                let record = circuit::Record::<A, circuit::Plaintext<A>>::new(Mode::Private, output.clone());
                let Some(circuit::Entry::Private(circuit::Plaintext::Literal(circuit::Literal::U64(value), _))) =
                    record.data().values().next()
                else {
                    bail!("Malformed record output")
                };
                if index == 1 {
                    A::assert_eq(record.owner().to_field(), &owner)?;
                }
                A::assert(record.version().is_equal(&circuit::U8::one()))?;
                total += value.to_field();
                let (cipher, rvk) = record.encrypt_symmetric(&circuit::Scalar::new(Mode::Private, *coin));
                let cm = record.to_commitment(&program, &name, &rvk);
                let checksum = A::hash_bhp1024(&cipher.to_bits_le());
                let sender = &owner + A::hash_psd4(&[A::encryption_domain(), rvk, circuit::Field::one()]);
                for field in [cm, checksum, sender] {
                    use circuit::Eject;
                    A::assert_eq(&field, circuit::Field::<A>::new(Mode::Public, field.eject_value()))?;
                }
            }
            // Both addends are constrained to 64 bits. Their sum cannot wrap in the base field.
            A::assert_eq(total, amount.to_field())?;
            ensure!(A::is_satisfied(), "Invalid record payment");
            Ok(A::eject_assignment_and_reset())
        })
    }

    fn assignment(
        opening: &RecordOpening<N>,
        records: &[Credits<N>; 2],
        coins: &[Scalar<N>; 2],
    ) -> Result<circuit::Assignment<N::Field>> {
        macro_rules! assign {
            ($network:ty,$aleo:ty) => {{ RecordPayment::<$network>::synthesize::<$aleo>(cast(opening)?, cast(records)?, cast(coins)?)? }};
        }
        dispatch!(N, assign)
    }

    fn keys() -> Result<&'static Keys<N>> {
        cached_keys!(N, PAY, {
            let owner = Address::try_from(&PrivateKey::<N>::try_from(Field::one())?)?;
            let opening =
                RecordOpening { owner, serial: Field::one(), tag: Field::one(), amount: 2, blind: Field::one() };
            let sample = credits(owner, 1, Scalar::one())?;
            Self::assignment(&opening, &[sample.clone(), sample], &[Scalar::one(); 2])?
        })
    }

    pub fn prove<R: Rng + CryptoRng>(
        opening: &RecordOpening<N>,
        recipient: Address<N>,
        amount: u64,
        rng: &mut R,
    ) -> Result<(Self, Proof<N>)> {
        ensure!(amount > 0, "Expected a nonzero payment");
        let change = opening.amount.checked_sub(amount).ok_or_else(|| anyhow!("Insufficient record balance"))?;
        let coins = [Scalar::rand(rng), Scalar::rand(rng)];
        let records = [credits(recipient, amount, coins[0])?, credits(opening.owner, change, coins[1])?];
        let assignment = Self::assignment(opening, &records, &coins)?;
        let output = |i: usize| -> Result<_> {
            let (cipher, rvk) = records[i].encrypt_symmetric(coins[i])?;
            let cm = records[i].to_commitment(&ProgramID::credits(), &"credits".parse()?, &rvk)?;
            let sender = opening.owner.to_field()? + N::hash_psd4(&[N::encryption_domain(), rvk, Field::one()])?;
            Ok((cm, cipher, sender))
        };
        Ok((Self { outputs: [output(0)?, output(1)?] }, Self::keys()?.0.prove(PAY, VERSION, &assignment, rng)?))
    }

    pub fn verify(
        owner: Address<N>,
        serial: Field<N>,
        tag: Field<N>,
        seal: Field<N>,
        outputs: [[Field<N>; 3]; 2],
        proof: &Proof<N>,
    ) -> Result<()> {
        let mut inputs = vec![N::Field::one(), *owner.to_field()?, *serial, *tag, *seal];
        inputs.extend(outputs.into_iter().flatten().map(|f| *f));
        ensure!(Self::keys()?.1.verify(PAY, VERSION, &inputs, proof), "Invalid alias payment outputs");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_record_binds_original_serial_and_owner() -> Result<()> {
        fn check<N: Network>() -> Result<u64> {
            let old = PrivateKey::<N>::try_from(Field::one())?;
            let cm = Field::from_u64(27);
            let seal = HistoricalRecord::<N>::seal(&old, cm)?;
            let assignment = HistoricalRecord::assignment(&old, cm, seal)?;
            assert_eq!(assignment.num_public(), 2);
            assert!(HistoricalRecord::assignment(&old, cm + Field::one(), seal).is_err());
            assert!(HistoricalRecord::assignment(&PrivateKey::try_from(Field::from_u64(4))?, cm, seal).is_err());
            Ok(assignment.num_constraints())
        }
        assert_eq!(check::<MainnetV0>()?, check::<TestnetV0>()?);
        Ok(())
    }

    #[test]
    fn legacy_signer_binding_is_specific_to_the_root_request() -> Result<()> {
        type N = MainnetV0;
        let owner = Address::<N>::try_from(&PrivateKey::try_from(Field::one())?)?;
        let tvk = Field::from_u64(42);
        let tcm = N::hash_psd2(&[tvk])?;
        let scm = N::hash_psd2(&[owner.to_field()?, tvk])?;
        let id = LegacySigner::identity(owner)?;
        let fields = [id, tcm, scm];
        let assignment = LegacySigner::<N>::assignment(owner, tvk, fields)?;
        assert_eq!(assignment.num_public(), 4);
        for i in 0..3 {
            let mut incorrect = fields;
            incorrect[i] += Field::one();
            assert!(LegacySigner::assignment(owner, tvk, incorrect).is_err());
        }
        Ok(())
    }

    #[test]
    fn migration_requires_both_distinct_legacy_signatures() -> Result<()> {
        fn check<N: Network>() -> Result<u64> {
            let rng = &mut TestRng::fixed(313);
            let key = PrivateKey::<N>::new(rng)?;
            let statement = MigrationStatement { owner: Address::try_from(&key)?, intent: Field::one() };
            let [a, b] = statement.signatures(&key, rng)?;
            let assignment = statement.assignment(&[a, b])?;
            assert_eq!(assignment.num_public(), 3);
            assert!(statement.assignment(&[a, a]).is_err());
            assert!(statement.assignment(&[b, a]).is_err());
            assert!(statement.assignment(&[b, b]).is_err());
            Ok(assignment.num_constraints())
        }
        assert_eq!(check::<MainnetV0>()?, check::<TestnetV0>()?);
        Ok(())
    }

    #[test]
    fn test_private_alias_record_schema() -> Result<()> {
        let key = PrivateKey::<MainnetV0>::try_from(Field::one())?;
        let owner = Address::try_from(&key)?;
        let record = credits(owner, 42, Scalar::one())?;
        let (_, opening) = RecordOpening::recover(&key, &record)?;
        let view = ViewKey::try_from(&key)?;
        let restored = RecordOpening::restore(view, &record, opening.serial)?;
        assert_eq!(restored.seal()?, opening.seal()?);

        let data = record.data().clone();
        let mut extra = data.clone();
        extra.insert("extra".parse()?, Entry::Private(Plaintext::from(Literal::U64(U64::one()))));
        let private = record.owner().clone();
        let value = Plaintext::from(Literal::U64(U64::new(42)));
        let public_amount = [("microcredits".parse()?, Entry::Public(value.clone()))].into_iter().collect();
        let wrong_type = [("microcredits".parse()?, Entry::Private(Plaintext::from(Literal::U8(U8::new(42)))))]
            .into_iter()
            .collect();
        for (owner, data, version) in [
            (private.clone(), data.clone(), 0),
            (private.clone(), data.clone(), 2),
            (Owner::Public(owner), data.clone(), 1),
            (Owner::Private(value), data, 1),
            (private.clone(), Default::default(), 1),
            (private.clone(), public_amount, 1),
            (private.clone(), wrong_type, 1),
            (private, extra, 1),
        ] {
            let invalid = Credits::from_plaintext(owner, data, *record.nonce(), U8::new(version))?;
            assert!(RecordOpening::recover(&key, &invalid).is_err());
            assert!(RecordOpening::restore(view, &invalid, opening.serial).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_private_alias_inclusion_requires_the_same_record() -> Result<()> {
        let rng = &mut TestRng::fixed(101);
        let key = PrivateKey::<TestnetV0>::new(rng)?;
        let owner = Address::try_from(&key)?;
        let record = credits(owner, 9, Scalar::rand(rng))?;
        let other = credits(owner, 9, Scalar::rand(rng))?;
        let (cm, first) = RecordOpening::recover(&key, &record)?;
        let (other_cm, second) = RecordOpening::recover(&key, &other)?;
        assert_ne!(first.serial, second.serial);
        assert_ne!(first.tag, second.tag);
        assert_ne!(first.seal()?, second.seal()?);
        let path = StatePath::single_record(cm, Field::one(), Default::default())?;
        let other_path = StatePath::single_record(other_cm, Field::one(), Default::default())?;
        assert!(RecordOpening::protect(&key, &record, &other_path, rng).is_err());
        assert!(RecordOpening::assignment(&key, &record, &other_path).is_err());
        assert_eq!(
            RecordOpening::assignment(&key, &record, &path)?.num_constraints(),
            RecordOpening::assignment(&key, &other, &other_path)?.num_constraints()
        );
        Ok(())
    }

    #[test]
    fn test_private_alias_amount_boundaries() -> Result<()> {
        let rng = &mut TestRng::fixed(102);
        let key = PrivateKey::<TestnetV0>::new(rng)?;
        let owner = Address::try_from(&key)?;
        let recipient = Address::try_from(&PrivateKey::new(rng)?)?;
        let coins = [Scalar::rand(rng), Scalar::rand(rng)];
        let input = |amount| RecordOpening::recover(&key, &credits(owner, amount, Scalar::one())?);
        let (_, maximum) = input(u64::MAX)?;
        let (_, one) = input(1)?;
        let outputs = |payment, change| -> Result<_> {
            Ok([credits(recipient, payment, coins[0])?, credits(owner, change, coins[1])?])
        };
        assert!(RecordPayment::prove(&one, recipient, 0, rng).is_err());
        assert!(RecordPayment::prove(&one, recipient, 2, rng).is_err());
        let full = RecordPayment::assignment(&maximum, &outputs(u64::MAX, 0)?, &coins)?;
        let partial = RecordPayment::assignment(&maximum, &outputs(1, u64::MAX - 1)?, &coins)?;
        assert_eq!(full.num_constraints(), partial.num_constraints());
        assert!(RecordPayment::assignment(&maximum, &outputs(u64::MAX - 1, 0)?, &coins).is_err());
        // A wrapping u64 sum would incorrectly conserve the one-microcredit input.
        assert!(RecordPayment::assignment(&one, &outputs(u64::MAX, 2)?, &coins).is_err());
        Ok(())
    }

    #[test]
    fn test_private_alias_conservation_and_ownership() -> Result<()> {
        type N = MainnetV0;
        let rng = &mut TestRng::fixed(41);
        let key = PrivateKey::<N>::new(rng)?;
        let owner = Address::try_from(&key)?;
        let recipient = Address::try_from(&PrivateKey::new(rng)?)?;
        let record = credits(owner, 10, Scalar::rand(rng))?;
        let (cm, opening) = RecordOpening::recover(&key, &record)?;
        let path = StatePath::single_record(cm, Field::zero(), Default::default())?;
        let (saved, proof) = RecordOpening::protect(&key, &record, &path, rng)?;
        let seal = opening.seal()?;
        let lock = RecordOpening::<N>::lock(opening.serial)?;
        assert_eq!(saved.seal()?, seal);
        RecordOpening::verify(path.global_state_root(), owner, lock, seal, &proof)?;
        assert!(RecordOpening::verify(path.global_state_root(), recipient, lock, seal, &proof).is_err());
        assert!(RecordOpening::verify(path.global_state_root(), owner, lock, seal + Field::one(), &proof).is_err());
        assert!(RecordOpening::verify(path.global_state_root(), owner, lock + Field::one(), seal, &proof).is_err());
        let other_root = (*path.global_state_root() + Field::one()).into();
        assert!(RecordOpening::verify(other_root, owner, lock, seal, &proof).is_err());
        let coins = [Scalar::one(); 2];
        let outputs = [credits(recipient, 4, coins[0])?, credits(owner, 6, coins[1])?];
        let n = RecordPayment::assignment(&opening, &outputs, &coins)?.num_constraints();
        let more = [outputs[0].clone(), credits(owner, 7, coins[1])?];
        assert!(RecordPayment::assignment(&opening, &more, &coins).is_err());
        let stolen = [outputs[0].clone(), credits(recipient, 6, coins[1])?];
        assert!(RecordPayment::assignment(&opening, &stolen, &coins).is_err());
        let other = [credits(owner, 3, coins[0])?, credits(owner, 7, coins[1])?];
        assert_eq!(n, RecordPayment::assignment(&opening, &other, &coins)?.num_constraints());
        let (payment, proof) = RecordPayment::prove(&opening, recipient, 4, rng)?;
        let fields = payment.outputs.map(|(cm, cipher, sender)| {
            [cm, N::hash_bhp1024(&cipher.to_bits_le()).expect("Valid fixed credits ciphertext"), sender]
        });
        RecordPayment::verify(owner, opening.serial, opening.tag, seal, fields, &proof)?;
        for (signer, serial, tag, seal) in [
            (recipient, opening.serial, opening.tag, seal),
            (owner, opening.serial + Field::one(), opening.tag, seal),
            (owner, opening.serial, opening.tag + Field::one(), seal),
            (owner, opening.serial, opening.tag, seal + Field::one()),
        ] {
            assert!(RecordPayment::verify(signer, serial, tag, seal, fields, &proof).is_err());
        }
        let verify = |outputs| RecordPayment::verify(owner, opening.serial, opening.tag, seal, outputs, &proof);
        assert!(verify([fields[1], fields[0]]).is_err());
        for output in 0..2 {
            for field in 0..3 {
                let mut changed = fields;
                changed[output][field] += Field::one();
                assert!(verify(changed).is_err(), "Unbound output {output}, field {field}");
            }
        }
        Ok(())
    }
}
