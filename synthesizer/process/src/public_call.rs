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
use console::program::{Argument, Future};
use itertools::Itertools;
use snarkvm_ledger_block::{BuiltinAddress, PublicCall};
use snarkvm_synthesizer_program::{CallOperator, FinalizeStoreTrait, RegistersTrait};
use snarkvm_utilities::try_vm_runtime;

fn has_legacy_address<N: Network>(value: &Plaintext<N>) -> bool {
    match value {
        Plaintext::Literal(literal, _) => matches!(literal, Literal::Address(_)),
        Plaintext::Struct(fields, _) => fields.values().any(has_legacy_address),
        Plaintext::Array(values, _) => values.iter().any(has_legacy_address),
    }
}

impl<N: Network> Stack<N> {
    /// Executes the credits finalize scope with the operands of its async instruction.
    pub fn finalize_builtin_credits(
        self: &Arc<Self>,
        state: FinalizeGlobalState,
        store: &dyn FinalizeStoreTrait<N>,
        function: Identifier<N>,
        arguments: Vec<Plaintext<N>>,
    ) -> Result<Vec<FinalizeOperation<N>>> {
        ensure!(
            *self.program_id() == ProgramID::credits()
                && matches!(
                    function.to_string().as_str(),
                    "transfer_public"
                        | "bond_public"
                        | "bond_validator"
                        | "unbond_public"
                        | "claim_unbond_public"
                        | "set_validator_state"
                ),
            "Invalid built-in finalize scope"
        );
        let future =
            Future::new(*self.program_id(), function, arguments.into_iter().map(Argument::Plaintext).collect());
        let (operations, _) =
            crate::finalize::finalize_future(state, store, self, &future, None, HashMap::new(), HashMap::new())?;
        Ok(operations)
    }

    /// Prices the static call tree and its finalize scopes at the active command rates.
    pub fn public_call_cost(
        &self,
        call: &PublicCall<N>,
        signer: BuiltinAddress<N>,
        height: u32,
        restricted: &dyn Fn(ProgramID<N>, Identifier<N>) -> bool,
    ) -> Result<u64> {
        let version = N::CONSENSUS_VERSION(height)?;
        ensure!(
            version.prices_identities() && N::PUBLIC_CALL_HEIGHT.is_some_and(|h| height >= h),
            "Public calls are inactive"
        );
        ensure!(
            call.program == *self.program_id() && call.edition == *self.program_edition(),
            "Public program edition mismatch"
        );
        ensure!(
            call.program != ProgramID::credits()
                && call.program != aleo_protocol_controls::protocol_controls_program_id(),
            "Reserved public program"
        );
        let function = self.get_function_ref(&call.function)?;
        ensure!(function.inputs().len() == call.inputs.len(), "Public input count mismatch");
        for (input, value) in function.inputs().iter().zip_eq(&call.inputs) {
            let ValueType::Public(ty) = input.value_type() else { bail!("Expected public plaintext input") };
            self.matches_plaintext(value, ty)?;
            ensure!(
                !matches!(signer, BuiltinAddress::Transparent(_)) || !has_legacy_address(value),
                "Legacy destination is disabled"
            );
        }
        ensure!(call.callee_editions.len() + 1 < Transaction::<N>::MAX_TRANSITIONS, "Too many public calls");
        let mut editions = call.callee_editions.iter();
        let raw = self.price_public_function(call.function, version, &mut editions, restricted, 0)?;
        ensure!(editions.next().is_none(), "Unused callee edition");
        let cost = raw / N::ARC_0005_COMPUTE_DISCOUNT;
        ensure!((1..=N::TRANSACTION_SPEND_LIMIT[1].1).contains(&cost), "Public call exceeds spend limit");
        Ok(cost)
    }

    fn price_public_function(
        &self,
        function_name: Identifier<N>,
        version: ConsensusVersion,
        editions: &mut std::slice::Iter<'_, u16>,
        restricted: &dyn Fn(ProgramID<N>, Identifier<N>) -> bool,
        depth: usize,
    ) -> Result<u64> {
        ensure!(depth < N::MAX_DATA_DEPTH, "Public call nesting limit exceeded");
        let function = self.get_function_ref(&function_name)?;
        ensure!(
            function.inputs().iter().all(|i| matches!(i.value_type(), ValueType::Public(_))),
            "Private input in public call"
        );
        ensure!(
            function.outputs().iter().all(|o| matches!(o.value_type(), ValueType::Future(_) | ValueType::Public(_))),
            "Private output in public call"
        );
        let mut raw = if let Some(finalize) = function.finalize_logic() {
            ensure!(
                !finalize.commands().iter().any(|cmd| cmd.is_rand_chacha()),
                "Public finalize requires a transition for randomness"
            );
            cost::finalize_cost_for_single_function_raw(self, &function_name, ConsensusFeeVersion::V3, Some(version))?
        } else {
            500
        };
        let body = function.instructions();
        let types = FinalizeTypes::public_body(self, &function_name, body)?;
        let price = |instruction: &Instruction<N>, types: &FinalizeTypes<N>| {
            ensure!(
                !matches!(instruction, Instruction::Call(_) | Instruction::CallDynamic(_) | Instruction::Async(_)),
                "Unsupported nested call"
            );
            cost_per_command(
                self,
                types,
                &Command::Instruction(instruction.clone()),
                ConsensusFeeVersion::V3,
                Some(version),
            )
        };
        for instruction in body {
            let charge = match instruction {
                Instruction::Async(dispatch) => {
                    ensure!(*dispatch.function_name() == function_name, "Invalid public dispatch");
                    500 * (1 + u64::try_from(dispatch.operands().len())?)
                }
                Instruction::Call(inner) => {
                    let mut charge = 500 * (1 + u64::try_from(inner.operands().len())?);
                    match inner.operator() {
                        CallOperator::Resource(name) => {
                            let closure = self.program().get_closure_ref(name)?;
                            let local = FinalizeTypes::public_body(self, name, closure.instructions())?;
                            for step in closure.instructions() {
                                charge = charge
                                    .checked_add(price(step, &local)?)
                                    .ok_or_else(|| anyhow!("Closure cost overflow"))?;
                            }
                        }
                        CallOperator::Locator(locator) => {
                            let id = *locator.program_id();
                            ensure!(
                                id != ProgramID::credits()
                                    && id != aleo_protocol_controls::protocol_controls_program_id(),
                                "Reserved public program"
                            );
                            ensure!(!restricted(id, *locator.resource()), "Restricted nested entry point");
                            let child = self.get_external_stack(&id)?;
                            ensure!(
                                editions.next().copied() == Some(*child.program_edition()),
                                "Missing or stale callee edition for {locator}"
                            );
                            let nested = child.price_public_function(
                                *locator.resource(),
                                version,
                                editions,
                                restricted,
                                depth + 1,
                            )?;
                            charge = charge.checked_add(nested).ok_or_else(|| anyhow!("Nested cost overflow"))?;
                        }
                    }
                    charge
                }
                _ => price(instruction, &types)?,
            };
            raw = raw.checked_add(charge).ok_or_else(|| anyhow!("Public call cost overflow"))?;
        }
        Ok(raw)
    }

    /// Executes a checked call and hands its static futures to the standard finalize interpreter.
    pub fn run_public_call(
        self: &Arc<Self>,
        state: FinalizeGlobalState,
        store: &dyn FinalizeStoreTrait<N>,
        call: &PublicCall<N>,
        signer: BuiltinAddress<N>,
        restricted: &dyn Fn(ProgramID<N>, Identifier<N>) -> bool,
    ) -> Result<Vec<FinalizeOperation<N>>> {
        self.public_call_cost(call, signer, state.block_height(), restricted)?;
        let signer = Plaintext::from(match signer {
            BuiltinAddress::Legacy(address) => Literal::Address(address),
            BuiltinAddress::Transparent(address) => Literal::Transparent(address),
        });
        let inputs = call.inputs.iter().cloned().map(Value::Plaintext).collect();
        let mut outputs = self.evaluate_public_function(state, call.function, inputs, &signer, signer.clone())?;
        let Some(Value::Future(future)) = outputs.pop() else { return Ok(Vec::new()) };
        let (ops, _) =
            crate::finalize::finalize_future(state, store, self, &future, None, HashMap::new(), HashMap::new())?;
        ensure!(ops.len() <= usize::from(N::LATEST_MAX_WRITES()), "Public call exceeds write limit");
        Ok(ops)
    }

    fn evaluate_public_function(
        &self,
        state: FinalizeGlobalState,
        function_name: Identifier<N>,
        inputs: Vec<Value<N>>,
        signer: &Plaintext<N>,
        caller: Plaintext<N>,
    ) -> Result<Vec<Value<N>>> {
        let function = self.get_function_ref(&function_name)?;
        let body = function.instructions();
        let types = FinalizeTypes::public_body(self, &function_name, body)?;
        let mut frame = FinalizeRegisters::new(state, None, function_name, types, None);
        frame.public_caller = Some(caller);
        frame.public_signer = Some(signer.clone());
        ensure!(function.inputs().len() == inputs.len(), "Public input count mismatch");
        for (input, value) in function.inputs().iter().zip_eq(inputs) {
            frame.store(self, input.register(), value)?;
        }
        for instruction in body {
            if let Instruction::Async(dispatch) = instruction {
                let args = dispatch
                    .operands()
                    .iter()
                    .map(|operand| {
                        Ok(match frame.load(self, operand)? {
                            Value::Plaintext(value) => Argument::Plaintext(value),
                            Value::Future(future) => Argument::Future(future),
                            _ => bail!("Unsupported public dispatch argument"),
                        })
                    })
                    .collect::<Result<_>>()?;
                let future = Future::new(*self.program_id(), function_name, args);
                frame.store(self, &dispatch.destinations()[0], Value::Future(future))?;
            } else if let Instruction::Call(inner) = instruction {
                let name = match inner.operator() {
                    CallOperator::Locator(locator) => {
                        let child = self.get_external_stack(locator.program_id())?;
                        let args = inner.operands().iter().map(|op| frame.load(self, op)).collect::<Result<_>>()?;
                        let caller = Plaintext::from(Literal::Address(self.program_id().to_address()?));
                        let results =
                            child.evaluate_public_function(state, *locator.resource(), args, signer, caller)?;
                        ensure!(results.len() == inner.destinations().len(), "Public output count mismatch");
                        for (value, register) in results.into_iter().zip_eq(inner.destinations()) {
                            frame.store(self, &register, value)?;
                        }
                        continue;
                    }
                    CallOperator::Resource(name) => name,
                };
                let closure = self.program().get_closure_ref(name)?;
                let types = FinalizeTypes::public_body(self, name, closure.instructions())?;
                let mut local = FinalizeRegisters::new(state, None, *name, types, None);
                local.public_caller.clone_from(&frame.public_caller);
                local.public_signer.clone_from(&frame.public_signer);
                for (input, operand) in closure.inputs().iter().zip_eq(inner.operands()) {
                    local.store(self, input.register(), frame.load(self, operand)?)?;
                }
                for step in closure.instructions() {
                    try_vm_runtime(|| step.finalize(self, None, &mut local))
                        .map_err(|_| anyhow!("Public closure failed"))??;
                }
                for (output, register) in closure.outputs().iter().zip_eq(inner.destinations()) {
                    frame.store(self, &register, local.load(self, output.operand())?)?;
                }
            } else {
                try_vm_runtime(|| instruction.finalize(self, None, &mut frame))
                    .map_err(|_| anyhow!("Public instruction failed"))??;
            }
        }
        function.outputs().iter().map(|output| frame.load(self, output.operand())).collect()
    }
}
