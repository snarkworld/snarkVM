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

//! BLAKE2b-512 for the fixed, nonempty byte strings in the Z input witness (RFC 7693).

use circuit::{Aleo, Boolean, U64, environment::prelude::*};
use console::types::U64 as NativeU64;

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

fn rotate<A: Aleo>(value: U64<A>, count: usize) -> U64<A> {
    let mut bits = value.to_bits_le();
    bits.rotate_left(count);
    U64::from_bits_le(&bits)
}

fn mix<A: Aleo>(v: &mut [U64<A>; 16], [a, b, c, d]: [usize; 4], x: &U64<A>, y: &U64<A>) {
    for (word, r, s) in [(x, 32, 24), (y, 16, 63)] {
        // The carry of three unsigned 64-bit addends fits in two bits.
        let sum = v[a].to_field() + v[b].to_field() + word.to_field();
        v[a] = U64::from_bits_le(&sum.to_lower_bits_le(66)[..64]);
        v[d] = rotate(&v[d] ^ &v[a], r);
        v[c] = v[c].add_wrapped(&v[d]);
        v[b] = rotate(&v[b] ^ &v[c], s);
    }
}

pub(super) fn hash<A: Aleo>(domain: &[u8; 16], input: &[Boolean<A>]) -> Vec<Boolean<A>> {
    let mut bits = input.to_vec();
    let size = bits.len() / 8;
    bits.resize(size.next_multiple_of(128) * 8, Boolean::constant(false));
    let constant = |v| U64::<A>::constant(NativeU64::new(v));
    let mut h = IV.map(constant);
    h[0] = constant(IV[0] ^ 0x01010040);
    for (i, word) in domain.as_chunks::<8>().0.iter().enumerate() {
        h[6 + i] = constant(IV[6 + i] ^ u64::from_le_bytes(*word));
    }
    for (index, block) in bits.chunks_exact(1024).enumerate() {
        let m = block.chunks_exact(64).map(U64::<A>::from_bits_le).collect::<Vec<_>>();
        let mut v: [_; 16] = std::array::from_fn(|i| if i < 8 { h[i].clone() } else { constant(IV[i - 8]) });
        let end = (index + 1) * 128;
        v[12] = constant(IV[4] ^ end.min(size) as u64);
        if end >= size {
            v[14] = constant(!IV[6]);
        }
        for schedule in SIGMA.iter().cycle().take(12) {
            for i in 0..4 {
                mix(&mut v, [i, i + 4, i + 8, i + 12], &m[schedule[i * 2]], &m[schedule[i * 2 + 1]]);
            }
            for i in 0..4 {
                mix(
                    &mut v,
                    [i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4],
                    &m[schedule[8 + i * 2]],
                    &m[schedule[9 + i * 2]],
                );
            }
        }
        for i in 0..8 {
            h[i] = &h[i] ^ &v[i] ^ &v[i + 8];
        }
    }
    h.iter().flat_map(|word| word.to_bits_le()).collect()
}
