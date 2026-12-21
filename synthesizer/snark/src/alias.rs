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
use circuit::{Inject, Mode, collections::merkle_tree::MerklePath as CircuitPath};
use console::{network::MerklePath, types::Field};
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use std::any::Any;

const FUNCTION: &str = "credits_t.aleo/transfer_alias";
const VERSION: VarunaVersion = VarunaVersion::V3;
type Keys<N> = (ProvingKey<N>, VerifyingKey<N>);

/// The validator constructs the statement from the canonical transaction and the registered owner key.
/// The only public circuit inputs are the frozen root and a digest binding the leaf to this intent.
pub struct AliasStatement<N: Network> {
    pub root: Field<N>,
    pub leaf: [Field<N>; 7],
    pub intent: Field<N>,
}

impl<N: Network> AliasStatement<N> {
    pub fn proof_size() -> Result<usize> {
        proof_size::<N>(&[1], VERSION, true)
    }

    fn digest(&self) -> Result<Field<N>> {
        let mut fields = self.leaf.to_vec();
        fields.push(self.intent);
        N::hash_psd8(&fields)
    }

    fn synthesize<A: circuit::Aleo<Network = N>>(
        &self,
        path: &MerklePath<N, 32>,
    ) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| {
            let root = circuit::Field::<A>::new(Mode::Public, self.root);
            let digest = circuit::Field::<A>::new(Mode::Public, self.digest()?);
            let mut fields = self.leaf.map(|f| circuit::Field::<A>::new(Mode::Private, f)).to_vec();
            let path = CircuitPath::<A, 32>::new(Mode::Private, path.clone());
            A::assert(A::verify_merkle_path_psd(&path, &root, &fields))?;
            fields.push(circuit::Field::<A>::new(Mode::Private, self.intent));
            A::assert_eq(A::hash_psd8(&fields), digest)?;
            ensure!(A::is_satisfied(), "Unsatisfied alias membership circuit");
            Ok(A::eject_assignment_and_reset())
        })
    }

    fn assignment(&self, path: &MerklePath<N, 32>) -> Result<circuit::Assignment<N::Field>> {
        macro_rules! synthesize {
            ($network:ty, $aleo:ty) => {{
                let statement = (self as &dyn Any)
                    .downcast_ref::<AliasStatement<$network>>()
                    .ok_or_else(|| anyhow!("Wrong alias network"))?;
                let path = (path as &dyn Any)
                    .downcast_ref::<MerklePath<$network, 32>>()
                    .ok_or_else(|| anyhow!("Wrong alias path network"))?;
                let result: Box<dyn Any> = Box::new(statement.synthesize::<$aleo>(path)?);
                result.downcast::<circuit::Assignment<N::Field>>().map(|a| *a).map_err(|_| anyhow!("Wrong alias field"))
            }};
        }
        match N::ID {
            MainnetV0::ID => synthesize!(MainnetV0, circuit::AleoV0),
            TestnetV0::ID => synthesize!(TestnetV0, circuit::AleoTestnetV0),
            _ => bail!("Unsupported alias network"),
        }
    }

    fn keys() -> Result<&'static Keys<N>> {
        // Both nodes and wallets derive the same circuit from a fixed one-leaf tree.
        static MAIN: OnceLock<Result<Keys<MainnetV0>>> = OnceLock::new();
        static TEST: OnceLock<Result<Keys<TestnetV0>>> = OnceLock::new();
        let cache: &dyn Any = match N::ID {
            MainnetV0::ID => &MAIN,
            TestnetV0::ID => &TEST,
            _ => bail!("Unsupported alias network"),
        };
        let cache =
            cache.downcast_ref::<OnceLock<Result<Keys<N>>>>().ok_or_else(|| anyhow!("Unknown alias key network"))?;
        cache
            .get_or_init(|| {
                let leaf = [Field::<N>::zero(); 7];
                let tree = N::merkle_tree_psd::<32>(&[leaf.to_vec()])?;
                let example = Self { root: *tree.root(), leaf, intent: Field::zero() };
                let assignment = example.assignment(&tree.prove(0, &leaf.to_vec())?)?;
                UniversalSRS::load()?.to_circuit_key(FUNCTION, &assignment)
            })
            .as_ref()
            .map_err(|e| anyhow!("Alias circuit setup failed: {e}"))
    }

    pub fn prove<R: Rng + CryptoRng>(&self, path: &MerklePath<N, 32>, rng: &mut R) -> Result<Proof<N>> {
        ensure!(N::verify_merkle_path_psd(path, &self.root, &self.leaf.to_vec()), "Invalid alias membership");
        Self::keys()?.0.prove(FUNCTION, VERSION, &self.assignment(path)?, rng)
    }

    pub fn verify(&self, proof: &Proof<N>) -> Result<()> {
        let inputs = [N::Field::one(), *self.root, *self.digest()?];
        ensure!(Self::keys()?.1.verify(FUNCTION, VERSION, &inputs, proof), "Invalid alias membership proof");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_circuit_matches_native_membership() -> Result<()> {
        fn check<N: Network>() -> Result<u64> {
            let leaves = [vec![Field::<N>::zero(); 7], vec![Field::one(); 7]];
            let tree = N::merkle_tree_psd::<32>(&leaves)?;
            let mut counts = [0; 2];
            for (index, leaf) in leaves.iter().enumerate() {
                let path = tree.prove(index, leaf)?;
                let statement = AliasStatement::<N> { root: *tree.root(), leaf: [leaf[0]; 7], intent: Field::one() };
                assert!(N::verify_merkle_path_psd(&path, &statement.root, leaf));
                let assignment = statement.assignment(&path)?;
                assert_eq!(assignment.num_public(), 3);
                counts[index] = assignment.num_constraints();
                let other = tree.prove(1 - index, &leaves[1 - index])?;
                assert!(!N::verify_merkle_path_psd(&other, &statement.root, leaf));
                assert!(statement.assignment(&other).is_err());
            }
            assert_eq!(counts[0], counts[1]);
            Ok(counts[0])
        }
        assert_eq!(check::<MainnetV0>()?, check::<TestnetV0>()?);
        Ok(())
    }
}
