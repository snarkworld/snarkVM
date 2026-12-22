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
use console::program::{Identifier, Plaintext, ProgramID};

/// A top-level public entry point. Finalize arguments are derived by validators.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicCall<N: Network> {
    pub program: ProgramID<N>,
    pub edition: u16,
    pub function: Identifier<N>,
    pub inputs: Vec<Plaintext<N>>,
    /// One signed edition per external function invocation, in depth-first instruction order.
    pub callee_editions: Vec<u16>,
}

impl<N: Network> PublicCall<N> {
    pub(super) const MAX_BYTES: u16 = 8192;

    pub fn new(
        program: ProgramID<N>,
        edition: u16,
        function: Identifier<N>,
        inputs: Vec<Plaintext<N>>,
    ) -> Result<Self> {
        let call = Self { program, edition, function, inputs, callee_editions: Vec::new() };
        call.encode()?;
        Ok(call)
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        ensure!(self.program != ProgramID::credits(), "Credits require a native operation");
        ensure!(self.inputs.len() <= N::MAX_INPUTS, "Too many public inputs");
        let mut bytes = self.program.to_bytes_le()?;
        self.edition.write_le(&mut bytes)?;
        self.function.write_le(&mut bytes)?;
        u8::try_from(self.inputs.len())?.write_le(&mut bytes)?;
        for input in &self.inputs {
            input.write_le(&mut bytes)?;
            ensure!(bytes.len() <= usize::from(Self::MAX_BYTES), "Oversized public call");
        }
        ensure!(self.callee_editions.len() + 1 < crate::Transaction::<N>::MAX_TRANSITIONS, "Too many external calls");
        for edition in &self.callee_editions {
            edition.write_le(&mut bytes)?;
        }
        ensure!(bytes.len() <= usize::from(Self::MAX_BYTES), "Oversized public call");
        Ok(bytes)
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= usize::from(Self::MAX_BYTES), "Oversized public call");
        let mut reader = bytes;
        let program = ProgramID::read_le(&mut reader)?;
        let edition = u16::read_le(&mut reader)?;
        let function = Identifier::read_le(&mut reader)?;
        let count = usize::from(u8::read_le(&mut reader)?);
        ensure!(count <= N::MAX_INPUTS, "Too many public inputs");
        let inputs = (0..count).map(|_| Plaintext::read_le(&mut reader)).collect::<IoResult<_>>()?;
        ensure!(reader.len().is_multiple_of(2), "Incomplete callee edition");
        let callee_editions = (0..reader.len() / 2).map(|_| u16::read_le(&mut reader)).collect::<IoResult<_>>()?;
        let call = Self { program, edition, function, inputs, callee_editions };
        ensure!(reader.is_empty() && call.encode()? == bytes, "Noncanonical public call");
        Ok(call)
    }

    pub fn action(&self, compute: u64) -> Result<BuiltinAction<N>> {
        ensure!(N::PUBLIC_CALL_HEIGHT.is_some(), "Public calls are disabled");
        let bytes = self.encode()?;
        Ok(BuiltinAction::PublicCall {
            digest: N::hash_bhp1024(&to_bits_le![b"aleo/public/call/v1", bytes])?,
            length: u16::try_from(bytes.len())?,
            compute,
        })
    }
}

impl<N: Network> SignedBuiltin<N> {
    pub fn public_call(&self) -> Option<&PublicCall<N>> {
        self.public_call.as_deref()
    }

    pub fn with_public_call(mut self, call: PublicCall<N>) -> Result<Self> {
        ensure!(matches!(self.body.action, BuiltinAction::PublicCall { .. }), "Expected public call");
        self.public_call = Some(Box::new(call));
        self.verify()?;
        Ok(self)
    }

    pub(super) fn check_public_call(&self) -> Result<()> {
        match (&self.body.action, self.public_call()) {
            (BuiltinAction::PublicCall { compute, .. }, Some(call)) => {
                ensure!(self.body.action == call.action(*compute)?, "Public call commitment mismatch");
            }
            (BuiltinAction::PublicCall { .. }, None) | (_, Some(_)) => bail!("Unexpected or missing public call"),
            _ => (),
        }
        Ok(())
    }
}
