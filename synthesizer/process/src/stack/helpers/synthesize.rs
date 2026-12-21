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

use console::program::{DynamicRecord, ToFields};

use crate::{TranslationAssignment, compute_console_dynamic_or_external_record_id};

use super::*;

impl<N: Network> Stack<N> {
    /// Synthesizes the proving key and verifying key for the given function name.
    #[inline]
    pub fn synthesize_key<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        &self,
        function_name: &Identifier<N>,
        rng: &mut R,
    ) -> Result<()> {
        // If the proving and verifying key already exist, skip the synthesis for this function.
        if self.contains_proving_key(function_name) && self.contains_verifying_key(function_name) {
            return Ok(());
        }

        self.synthesize_function::<A, R>(function_name, false, false, rng)
    }

    /// Builds the local transfer circuit from the credits program and a canonical sample.
    /// Its keys never replace the legacy keys loaded from network parameters.
    pub fn synthesize_transparent_transfer<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        &self,
        function_name: &Identifier<N>,
        rng: &mut R,
    ) -> Result<()> {
        ensure!(
            Transition::transparent_recipient_index(self.program_id(), function_name).is_some(),
            "Unsupported transparent transfer circuit"
        );
        if self.transparent_transfers.read().contains_key(function_name) {
            return Ok(());
        }
        self.synthesize_function::<A, R>(function_name, true, false, rng)
    }

    pub fn synthesize_account<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        &self,
        name: &Identifier<N>,
        rng: &mut R,
    ) -> Result<()> {
        self.check_account_function(name)?;
        if !self.account_keys.read().contains_key(name) {
            self.synthesize_function::<A, R>(name, false, true, rng)?;
        }
        Ok(())
    }

    pub fn check_account_function(&self, name: &Identifier<N>) -> Result<usize> {
        ensure!(
            N::CREDITS_ALIAS_FREEZE_HEIGHT.is_some()
                && ((*self.program_id() == ProgramID::credits() && *name == "fee_public".parse::<Identifier<N>>()?)
                    || (!crate::aleo_protocol_controls::is_built_in_program(self.program_id())
                        && (self.program().contains_constructor() || *self.program_edition() > 0))),
            "Unsupported account program"
        );
        let function = self.get_function_ref(name)?;
        ensure!(
            !self.contains_dynamic_call(name)? && self.get_minimum_number_of_calls(name)? == 1,
            "Account calls must use a single transition"
        );
        ensure!(
            function
                .input_types()
                .iter()
                .all(|v| matches!(v, ValueType::Public(_) | ValueType::Private(_) | ValueType::Record(_))),
            "Unsupported account input"
        );
        let outputs = function.output_types();
        ensure!(
            outputs.iter().all(|v| matches!(
                v,
                ValueType::Public(_) | ValueType::Private(_) | ValueType::Record(_) | ValueType::Future(_)
            )),
            "Unsupported account output"
        );
        Ok(outputs.iter().filter(|ty| matches!(ty, ValueType::Record(_))).count())
    }

    fn synthesize_function<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        &self,
        function_name: &Identifier<N>,
        transparent: bool,
        account: bool,
        rng: &mut R,
    ) -> Result<()> {
        // Retrieve the program ID.
        let program_id = self.program_id();
        // Retrieve the function input types.
        let input_types = self.get_function(function_name)?.input_types();
        // Retrieve the program checksum, if the program has a constructor.
        let program_checksum = match self.program().contains_constructor() {
            true => Some(self.program_checksum_as_field()?),
            false => None,
        };

        // Initialize a burner private key.
        let burner_private_key = PrivateKey::new(rng)?;
        // Compute the burner address.
        let burner_address = Address::try_from(&burner_private_key)?;
        // Sample the inputs.
        let mut inputs = input_types
            .iter()
            .map(|input_type| match input_type {
                ValueType::ExternalRecord(locator) => {
                    // Retrieve the external stack.
                    let stack = self.get_external_stack(locator.program_id())?;
                    // Sample the input.
                    stack.sample_value(&burner_address, &ValueType::Record(*locator.resource()).into(), rng)
                }
                _ => self.sample_value(&burner_address, &input_type.into(), rng),
            })
            .collect::<Result<Vec<_>>>()?;
        if transparent {
            let sample = console::account::TAddress::try_from([1; console::account::TAddress::SIZE_IN_BYTES])?;
            let index = Transition::transparent_recipient_index(program_id, function_name)
                .ok_or_else(|| anyhow!("Missing credits recipient"))?;
            inputs[index] = Value::from(Literal::Transparent(sample));
        }
        // Set 'is_root' to true. In particular, this guarantees self.caller is set to self.signer.
        let is_root = true;
        // Sample a dummy `root_tvk` for circuit synthesis.
        let root_tvk = None;
        // Sample a dummy `caller` for circuit synthesis.
        let caller = None;

        if account {
            for input in &mut inputs {
                if let Value::Record(record) = input {
                    *record = Record::<N, Plaintext<N>>::from_plaintext(
                        record.owner().clone(),
                        record.data().clone(),
                        *record.nonce(),
                        U8::one(),
                    )?;
                }
            }
            let count = self.check_account_function(function_name)?;
            let mut witness = snarkvm_ledger_block::AccountWitness::<N>::sample(count)?;
            let views = vec![Field::zero(); input_types.iter().filter(|v| matches!(v, ValueType::Record(_))).count()];
            witness.seals.clone_from(&views);
            let request = Request::prepare_account(
                burner_address,
                *program_id,
                *function_name,
                inputs,
                &input_types,
                &views,
                program_checksum,
                rng,
            )?;
            let authorization = Authorization::new(request.clone());
            let call_stack = CallStack::Synthesize(vec![request], burner_private_key, authorization);
            self.execute_account_function::<A, R>(call_stack, &witness, rng)?;
            ensure!(self.account_keys.read().contains_key(function_name), "Missing account circuit keys");
            return Ok(());
        }

        // Compute the request, with a burner private key.
        let request = Request::sign(
            &burner_private_key,
            *program_id,
            *function_name,
            inputs.into_iter(),
            &input_types,
            root_tvk,
            is_root,
            program_checksum,
            false,
            rng,
        )?;

        // Initialize the authorization.
        let authorization = Authorization::new(request.clone());
        // Initialize the call stack.
        let call_stack = CallStack::Synthesize(vec![request], burner_private_key, authorization);
        // Synthesize the circuit.
        let _response = self.execute_function::<A, R>(call_stack, caller, root_tvk, rng)?;

        if transparent {
            ensure!(self.transparent_transfers.read().contains_key(function_name), "Missing transparent transfer keys");
            return Ok(());
        }
        // Ensure the proving key exists.
        ensure!(self.contains_proving_key(function_name), "Function '{function_name}' is missing a proving key.");
        // Ensure the verifying key exists.
        ensure!(self.contains_verifying_key(function_name), "Function '{function_name}' is missing a verifying key.");
        Ok(())
    }

    /// Synthesizes and stores the `(proving_key, verifying_key)` for the given function name and assignment.
    #[inline]
    pub fn synthesize_from_assignment(
        &self,
        function_name: &Identifier<N>,
        assignment: &circuit::Assignment<N::Field>,
    ) -> Result<()> {
        // If the proving and verifying key already exist, skip the synthesis for this function.
        if self.contains_proving_key(function_name) && self.contains_verifying_key(function_name) {
            return Ok(());
        }

        // Synthesize the proving and verifying key.
        let (proving_key, verifying_key) = self.universal_srs.to_circuit_key(&function_name.to_string(), assignment)?;
        // Insert the proving key.
        self.insert_proving_key(function_name, proving_key)?;
        // Insert the verifying key.
        self.insert_verifying_key(function_name, verifying_key)
    }

    /// Synthesizes the proving key and verifying key for the translation circuit of the record with the given name.
    #[inline]
    pub fn synthesize_translation_key<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        &self,
        record_name: &Identifier<N>,
        rng: &mut R,
    ) -> Result<()> {
        // If the translation proving and verifying key already exist, skip the synthesis for this record.
        if self.contains_proving_key(record_name) && self.contains_verifying_key(record_name) {
            return Ok(());
        }

        // Construct a TranslationAssignment:
        let private_key = PrivateKey::new(rng)?;
        let address = Address::try_from(&private_key)?;
        let program_id = *self.program_id();
        let function_id = Field::<N>::from_u64(Uniform::rand(rng));
        let record_name = *record_name;
        let record_static = self.sample_record(&address, &record_name, Group::rand(rng), rng)?;
        let record_dynamic = DynamicRecord::<N>::from_record(&record_static)?;
        let translation_index: u16 = Uniform::rand(rng);
        let tvk = Uniform::rand(rng);
        let record_register_index = Uniform::rand(rng);
        let record_view_key = UniformExt::rand_option(rng);
        let gamma = UniformExt::rand_option(rng);
        // Compute the dynamic ID for external or dynamic record inputs/outputs.
        let id_dynamic = compute_console_dynamic_or_external_record_id(
            function_id,
            record_dynamic.to_fields()?,
            tvk,
            U16::new(record_register_index),
        )?;
        let is_to_static = Uniform::rand(rng);
        let is_external_record = Uniform::rand(rng);
        let id_static = Uniform::rand(rng);

        let translation_assignment = TranslationAssignment::new(
            record_static,
            record_dynamic,
            program_id,
            function_id,
            record_name,
            is_to_static,
            is_external_record,
            tvk,
            record_view_key,
            gamma,
            record_register_index,
            id_dynamic,
            id_static,
        );

        // Construct the translation circuit.
        let circuit_assignment =
            translation_assignment.to_circuit_assignment::<A>(translation_index, None, None, None)?;

        // Synthesize the proving and verifying key.
        let (proving_key, verifying_key) =
            self.universal_srs.to_circuit_key(&record_name.to_string(), &circuit_assignment)?;
        // Insert the proving key.
        self.insert_proving_key(&record_name, proving_key)?;
        // Insert the verifying key.
        self.insert_verifying_key(&record_name, verifying_key)
    }
}
