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
use console::Network;
use snarkvm_circuit_types::{U8, U32, U64};

// Unkeyed BLAKE2b-512, RFC 7693 sections 2 and 3.
const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn mix<A: Aleo>(state: &mut [U64<A>; 16], [a, b, c, d]: [usize; 4], x: &U64<A>, y: &U64<A>) {
    let rotate = |word: U64<A>, shift| {
        let mut bits = word.to_bits_le();
        bits.rotate_left(shift);
        U64::from_bits_le(&bits)
    };
    for (word, first, second) in [(x, 32, 24), (y, 16, 63)] {
        state[a] = state[a].add_wrapped(&state[b]).add_wrapped(word);
        state[d] = rotate(&state[d] ^ &state[a], first);
        state[c] = state[c].add_wrapped(&state[d]);
        state[b] = rotate(&state[b] ^ &state[c], second);
    }
}

fn blake2b<A: Aleo>(input: &[U8<A>]) -> [U8<A>; 64] {
    let constant = |v| U64::<A>::constant(console::U64::new(v));
    let mut h = IV.map(constant);
    h[0] ^= constant(0x01010040);
    let blocks = input.len().div_ceil(128).max(1);
    for i in 0..blocks {
        let end = ((i + 1) * 128).min(input.len());
        let mut bits = (&input[i * 128..end]).to_bits_le();
        bits.resize(1024, Boolean::constant(false));
        let words = bits.chunks_exact(64).map(U64::from_bits_le).collect::<Vec<_>>();
        let mut state = std::array::from_fn(|j| if j < 8 { h[j].clone() } else { constant(IV[j - 8]) });
        state[12] ^= constant(end as u64);
        if i + 1 == blocks {
            state[14] = !&state[14];
        }
        for row in SIGMA.iter().cycle().take(12) {
            for j in 0..4 {
                mix(&mut state, [j, 4 + j, 8 + j, 12 + j], &words[row[2 * j]], &words[row[2 * j + 1]]);
            }
            for j in 0..4 {
                mix(
                    &mut state,
                    [j, 4 + (j + 1) % 4, 8 + (j + 2) % 4, 12 + (j + 3) % 4],
                    &words[row[8 + 2 * j]],
                    &words[row[9 + 2 * j]],
                );
            }
        }
        for j in 0..8 {
            h[j] ^= &state[j] ^ &state[j + 8];
        }
    }
    let bits = h.to_bits_le();
    std::array::from_fn(|i| U8::from_bits_le(&bits[8 * i..8 * i + 8]))
}

fn bytes<A: Aleo>(domain: &[u8]) -> Vec<U8<A>> {
    domain.iter().map(|b| U8::constant(console::U8::new(*b))).collect()
}

fn registry_leaf<A: Aleo>(leaf: &[Field<A>; 7]) -> [U8<A>; 64] {
    let mut input = bytes(b"aleo/pq/registry/leaf/v1\0");
    input.extend(bytes::<A>(&A::Network::ID.to_le_bytes()));
    for field in leaf {
        let mut bits = field.to_bits_le();
        bits.resize(256, Boolean::constant(false));
        input.extend(bits.chunks_exact(8).map(U8::from_bits_le));
    }
    blake2b(&input)
}

fn registry_node<A: Aleo>(level: u8, right: &Boolean<A>, digest: &[U8<A>], sibling: &[U8<A>]) -> [U8<A>; 64] {
    let mut input = bytes(b"aleo/pq/registry/node/v1");
    input.push(U8::constant(console::U8::new(level)));
    for (left, other) in [(digest, sibling), (sibling, digest)] {
        input.extend((0..64).map(|i| U8::ternary(right, &other[i], &left[i])));
    }
    blake2b(&input)
}

fn root_fields<A: Aleo>(digest: &[U8<A>]) -> [Field<A>; 3] {
    let bits = digest.to_bits_le();
    [Field::from_bits_le(&bits[..176]), Field::from_bits_le(&bits[176..352]), Field::from_bits_le(&bits[352..])]
}

impl<A: Aleo> Request<A> {
    /// Binds the canonical ML-DSA-65 and ML-KEM-768 key bytes to the five account fields.
    pub fn account_key_fields(signing: &[U8<A>], sharing: &[U8<A>]) -> [Field<A>; 5] {
        if signing.len() != 1952 || sharing.len() != 1184 {
            A::halt("Incorrect account key width")
        }
        let mut signed = bytes(&[1]);
        signed.extend_from_slice(signing);
        let mut shared = bytes(b"aleo/pq/sharing/v1");
        shared.extend_from_slice(sharing);
        let mut bits = blake2b(&signed).to_bits_le();
        bits.extend(blake2b(&shared).to_bits_le());
        let width = A::BaseField::size_in_data_bits();
        std::array::from_fn(|i| Field::from_bits_le(&bits[i * width..((i + 1) * width).min(bits.len())]))
    }

    /// Checks all 512 bits of the address-sorted migration root with a private index and path.
    pub fn verify_migration_digest(
        root: &[Field<A>; 3],
        leaf: &[Field<A>; 7],
        index: &U32<A>,
        siblings: &[[U8<A>; 64]; 32],
    ) -> Boolean<A> {
        let bits = index.to_bits_le();
        let mut digest = registry_leaf(leaf);
        for level in 0..32u8 {
            let i = usize::from(level);
            digest = registry_node(level, &bits[i], &digest, &siblings[i]);
        }
        let fields = root_fields(&digest);
        fields[0].is_equal(&root[0]) & fields[1].is_equal(&root[1]) & fields[2].is_equal(&root[2])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Circuit;
    use snarkvm_console_account::{MigrationProof, TAddress, ZAddress};

    type N = <Circuit as Environment>::Network;

    fn inject(bytes: &[u8]) -> Vec<U8<Circuit>> {
        bytes.iter().map(|b| U8::new(Mode::Private, console::U8::new(*b))).collect()
    }

    #[test]
    fn blake2b_registry_vectors() {
        for (length, expected) in [
            (
                0usize,
                "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
            ),
            (
                1usize,
                "2fa3f686df876995167e7c2e5d74c4c7b6e48f8068fe0e44208344d480f7904c36963e44115fe3eb2a3ac8694c28bcb4f5a0f3276f2e79487d8219057a506e4b",
            ),
            (
                127usize,
                "b6292669ccd38d5f01caae96ba272c76a879a45743afa0725d83b9ebb26665b731f1848c52f11972b6644f554c064fa90780dbbbf3a89d4fc31f67df3e5857ef",
            ),
            (
                128usize,
                "2319e3789c47e2daa5fe807f61bec2a1a6537fa03f19ff32e87eecbfd64b7e0e8ccff439ac333b040f19b0c4ddd11a61e24ac1fe0f10a039806c5dcc0da3d115",
            ),
            (
                129usize,
                "f59711d44a031d5f97a9413c065d1e614c417ede998590325f49bad2fd444d3e4418be19aec4e11449ac1a57207898bc57d76a1bcf3566292c20c683a5c4648f",
            ),
        ] {
            let input = (0..length).map(|i| u8::try_from(i).expect("Input shorter than 256 bytes")).collect::<Vec<_>>();
            let digest = blake2b(&inject(&input));
            let actual = digest.iter().map(|b| format!("{:02x}", *b.eject_value())).collect::<String>();
            assert_eq!(actual, expected);
            assert!(Circuit::is_satisfied());
            Circuit::reset();
        }
    }

    #[test]
    fn registry_path_matches_wallet() -> Result<()> {
        let entries = (1..=3).map(|i| vec![console::Field::<N>::from_u64(i); 7]).collect::<Vec<_>>();
        let (expected, proof) = MigrationProof::build::<N>(&entries, Some(1))?;
        let proof = proof.expect("The second entry has a path");
        let leaf = std::array::from_fn(|i| Field::<Circuit>::new(Mode::Private, entries[1][i]));
        let mut digest = registry_leaf(&leaf).map(|b| *b.eject_value());
        assert!(Circuit::is_satisfied());
        Circuit::reset();
        let mut counts = vec![];
        for level in 0..32u8 {
            let bit = Boolean::new(Mode::Private, (proof.index >> level) & 1 != 0);
            digest = registry_node(level, &bit, &inject(&digest), &inject(&proof.siblings[level as usize]))
                .map(|b| *b.eject_value());
            counts.push(Circuit::num_constraints());
            assert!(Circuit::is_satisfied());
            Circuit::reset();
        }
        assert!(counts.iter().all(|n| *n == counts[0]));
        println!("BLAKE2b branch constraints {}", counts[0]);
        let fields = root_fields(&inject(&digest));
        assert_eq!(fields.map(|f| f.eject_value()), expected);
        assert!(Circuit::is_satisfied());
        Circuit::reset();
        Ok(())
    }

    #[test]
    #[ignore = "memory intensive"]
    fn full_migration_digest_path() -> Result<()> {
        let entries = (1..=3).map(|i| vec![console::Field::<N>::from_u64(i); 7]).collect::<Vec<_>>();
        let (expected, proof) = MigrationProof::build::<N>(&entries, Some(1))?;
        let proof = proof.expect("The second entry has a path");
        let mut counts = Vec::with_capacity(2);
        for valid in [true, false] {
            let root = expected.map(|f| Field::<Circuit>::new(Mode::Public, f));
            let leaf = std::array::from_fn(|i| Field::new(Mode::Private, entries[1][i]));
            let index = U32::new(Mode::Private, console::U32::new(proof.index));
            let mut path = proof.siblings;
            if !valid {
                path[31][63] ^= 0x80;
            }
            let siblings = path.map(|row| row.map(|byte| U8::new(Mode::Private, console::U8::new(byte))));
            let verified = Request::verify_migration_digest(&root, &leaf, &index, &siblings);
            assert_eq!(verified.eject_value(), valid);
            counts.push(Circuit::num_constraints());
            assert!(Circuit::is_satisfied());
            Circuit::reset();
        }
        assert_eq!(counts[0], counts[1]);
        println!("Full migration path constraints {}", counts[0]);
        Ok(())
    }

    #[test]
    fn key_digests_match_wallet() -> Result<()> {
        let signing = [19u8; 1952];
        let sharing = [0u8; 1184];
        let signer = TAddress::from_ml_dsa_65_public_key(&signing)?;
        let destination = ZAddress::new(signer, sharing)?;
        let fields = Request::<Circuit>::account_key_fields(&inject(&signing), &inject(&sharing));
        assert_eq!(
            fields.map(|f| f.eject_value()),
            ZAddress::account_fields::<N>(signer, destination.sharing_digest())?
        );
        println!("BLAKE2b key constraints {}", Circuit::num_constraints());
        assert!(Circuit::is_satisfied());
        Circuit::reset();
        Ok(())
    }
}
