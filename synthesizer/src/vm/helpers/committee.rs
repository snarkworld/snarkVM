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

#![allow(clippy::redundant_closure)]

use console::{
    account::{Address, TAddress},
    network::Network,
    prelude::{FromBytes, SizeInBytes, ToBytes, cfg_into_iter, cfg_iter, cfg_reduce},
    program::{Identifier, Literal, Plaintext, ProgramID, Value},
    types::{Boolean, U8, U64},
};
use snarkvm_ledger_block::BuiltinAddress;
use snarkvm_ledger_committee::Committee;
use snarkvm_ledger_store::{FinalizeStorage, FinalizeStore};

use anyhow::{Result, bail, ensure};
use indexmap::{IndexMap, indexmap};
use std::{collections::HashMap, str::FromStr};

use rayon::prelude::*;

pub(crate) const LEGACY_DELEGATOR_COUNT_KEY: &str = "aleo1qgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqanmpl0";
pub(crate) const TRANSPARENT_DELEGATOR_COUNT_KEY: u8 = 1;

/// Returns the committee given the committee map from finalize storage.
pub fn committee_and_delegated_maps_into_committee<N: Network>(
    starting_round: u64,
    committee_map: Vec<(Plaintext<N>, Value<N>)>,
    delegated_map: Vec<(Plaintext<N>, Value<N>)>,
) -> Result<Committee<N>> {
    Committee::new(starting_round, legacy_committee_members(&committee_map, &delegated_map)?)
}

pub(crate) fn legacy_committee_members<N: Network>(
    committee_map: &[(Plaintext<N>, Value<N>)],
    delegated_map: &[(Plaintext<N>, Value<N>)],
) -> Result<IndexMap<Address<N>, (u64, bool, u8)>> {
    // Prepare the identifiers.
    let is_open_identifier: Identifier<N> = Identifier::from_str("is_open")?;
    let commission_identifier: Identifier<N> = Identifier::from_str("commission")?;

    // Extract the committee members.
    committee_map
        .iter()
        .map(|(key, value)| {
            // Extract the address from the key.
            let address = match key {
                Plaintext::Literal(Literal::Address(address), _) => address,
                _ => bail!("Invalid committee key (missing address) - {key}"),
            };

            // Extract the committee state from the value.
            let (is_open, commission) = match value {
                Value::Plaintext(Plaintext::Struct(state, _)) => {
                    // Extract the is_open flag from the value.
                    let is_open = match state.get(&is_open_identifier) {
                        Some(Plaintext::Literal(Literal::Boolean(is_open), _)) => **is_open,
                        _ => bail!("Invalid committee state (missing boolean) - {value}"),
                    };
                    // Extract the commission from the value.
                    let commission = match state.get(&commission_identifier) {
                        Some(Plaintext::Literal(Literal::U8(commission), _)) => **commission,
                        _ => bail!("Invalid committee state (missing commission) - {value}"),
                    };
                    // Return the committee state.
                    (is_open, commission)
                }
                _ => bail!("Invalid committee value (missing struct) - {value}"),
            };

            // Extract the microcredits for the address from the delegated map.
            let Some(microcredits) = delegated_map.iter().find_map(|(delegated_key, delegated_value)| {
                // Retrieve the delegated address.
                let delegated_address = match delegated_key {
                    Plaintext::Literal(Literal::Address(address), _) => Some(address),
                    _ => None,
                };
                // Check if the address matches.
                match delegated_address == Some(address) {
                    // Extract the microcredits from the value.
                    true => match delegated_value {
                        Value::Plaintext(Plaintext::Literal(Literal::U64(microcredits), _)) => Some(**microcredits),
                        _ => None,
                    },
                    false => None,
                }
            }) else {
                bail!("Missing microcredits for committee member - {address}");
            };

            // Return the committee member.
            Ok((*address, (microcredits, is_open, commission)))
        })
        .collect()
}

/// Returns the stakers given the bonded map from finalize storage.
pub fn bonded_map_into_stakers<N: Network>(
    bonded_map: Vec<(Plaintext<N>, Value<N>)>,
) -> Result<IndexMap<Address<N>, (Address<N>, u64)>> {
    // Prepare the identifiers.
    let validator_identifier = Identifier::from_str("validator")?;
    let microcredits_identifier = Identifier::from_str("microcredits")?;

    // Convert the given key and value into a staker entry.
    let convert = |key, value| {
        // Extract the staker from the key.
        let address = match key {
            Plaintext::Literal(Literal::Address(address), _) => address,
            _ => bail!("Invalid bonded key (missing staker) - {key}"),
        };
        // Extract the bonded state from the value.
        match &value {
            Value::Plaintext(Plaintext::Struct(state, _)) => {
                // Extract the validator from the value.
                let validator = match state.get(&validator_identifier) {
                    Some(Plaintext::Literal(Literal::Address(validator), _)) => *validator,
                    _ => bail!("Invalid bonded state (missing validator) - {value}"),
                };
                // Extract the microcredits from the value.
                let microcredits = match state.get(&microcredits_identifier) {
                    Some(Plaintext::Literal(Literal::U64(microcredits), _)) => **microcredits,
                    _ => bail!("Invalid bonded state (missing microcredits) - {value}"),
                };
                // Return the bonded state.
                Ok((address, (validator, microcredits)))
            }
            _ => bail!("Invalid bonded value (missing struct) - {value}"),
        }
    };

    // Convert the bonded map into stakers.
    bonded_map.into_iter().map(|(key, value)| convert(key, value)).collect::<Result<IndexMap<_, _>>>()
}

/// Checks that the given committee from committee storage matches the given stakers.
pub fn ensure_stakers_matches<N: Network>(
    committee: &Committee<N>,
    stakers: &IndexMap<Address<N>, (Address<N>, u64)>,
) -> Result<()> {
    // Construct the validator map.
    let validator_map: IndexMap<_, _> = cfg_reduce!(
        cfg_into_iter!(stakers)
            .map(|(_, (validator, microcredits))| {
                if committee.members().contains_key(validator) {
                    Some(indexmap! {*validator => *microcredits})
                } else {
                    None
                }
            })
            .flatten(),
        || IndexMap::new(),
        |mut acc, e| {
            for (validator, microcredits) in e {
                let entry: &mut u64 = acc.entry(validator).or_default();
                *entry = entry.saturating_add(microcredits);
            }
            acc
        }
    );

    // Compute the total microcredits.
    let total_microcredits =
        cfg_reduce!(cfg_iter!(validator_map).map(|(_, microcredits)| *microcredits), || 0u64, |a, b| {
            // Add the staker's microcredits to the total microcredits.
            a.saturating_add(b)
        });

    // Ensure the committee and committee map match.
    ensure!(committee.members().len() == validator_map.len(), "Committee and validator map length do not match");
    // Ensure the total microcredits match.
    ensure!(committee.total_stake() == total_microcredits, "Committee and validator map total stake do not match");

    // Iterate over the committee and ensure the committee and validators match.
    for (validator, (microcredits, _, _)) in committee.members() {
        let candidate_microcredits = validator_map.get(validator);
        ensure!(candidate_microcredits.is_some(), "A validator is missing in finalize storage");
        ensure!(
            *microcredits == *candidate_microcredits.unwrap(),
            "Committee contains an incorrect 'microcredits' amount from stakers"
        );
    }

    Ok(())
}

/// Returns the next committee, given the current committee and stakers.
pub fn to_next_committee<N: Network>(
    current_committee: &Committee<N>,
    next_round: u64,
    next_delegated: &IndexMap<Address<N>, u64>,
) -> Result<Committee<N>> {
    if !current_committee.t_members().is_empty() {
        let members = current_committee
            .members()
            .iter()
            .map(|(validator, (_, is_open, commission))| {
                let stake = next_delegated
                    .get(validator)
                    .ok_or_else(|| anyhow::anyhow!("Missing rewarded stake for committee member - {validator}"))?;
                Ok((*validator, (*stake, *is_open, *commission)))
            })
            .collect::<Result<_>>()?;
        return Committee::new_with_t_members(next_round, members, current_committee.t_members().clone());
    }

    // Return the next committee.
    Committee::new(
        next_round,
        cfg_iter!(next_delegated)
            .flat_map(|(delegatee, microcredits)| {
                let Some((_, is_open, commission)) = current_committee.members().get(delegatee) else {
                    // Do nothing, as the delegatee is not part of the committee.
                    return None;
                };
                Some((*delegatee, (*microcredits, *is_open, *commission)))
            })
            .collect(),
    )
}

pub fn to_next_delegated<N: Network>(
    next_stakers: &IndexMap<Address<N>, (Address<N>, u64)>,
) -> IndexMap<Address<N>, u64> {
    // Construct the delegated map.
    let delegated_map: IndexMap<Address<N>, u64> = cfg_reduce!(
        cfg_into_iter!(next_stakers).map(|(_, (delegatee, microcredits))| indexmap! {*delegatee => *microcredits}),
        || IndexMap::new(),
        |mut acc, e| {
            for (delegatee, microcredits) in e {
                let entry: &mut u64 = acc.entry(delegatee).or_default();
                *entry = entry.saturating_add(microcredits);
            }
            acc
        }
    );

    delegated_map
}

/// Returns the committee map, bonded map, and delegated map, given the committee and stakers.
pub fn to_next_committee_bonded_delegated_map<N: Network>(
    next_committee: &Committee<N>,
    next_stakers: &IndexMap<Address<N>, (Address<N>, u64)>,
    next_delegated: &IndexMap<Address<N>, u64>,
) -> (Vec<(Plaintext<N>, Value<N>)>, Vec<(Plaintext<N>, Value<N>)>, Vec<(Plaintext<N>, Value<N>)>) {
    // Prepare the identifiers.
    let validator_identifier = Identifier::from_str("validator").expect("Failed to parse 'validator'");
    let microcredits_identifier = Identifier::from_str("microcredits").expect("Failed to parse 'microcredits'");
    let is_open_identifier = Identifier::from_str("is_open").expect("Failed to parse 'is_open'");
    let commission_identifier = Identifier::from_str("commission").expect("Failed to parse 'commission'");

    // Construct the committee map.
    let committee_map = cfg_iter!(next_committee.members())
        .map(|(validator, (_, is_open, commission))| {
            // Construct the committee state.
            let committee_state = indexmap! {
                is_open_identifier => Plaintext::from(Literal::Boolean(Boolean::new(*is_open))),
                commission_identifier => Plaintext::from(Literal::U8(U8::new(*commission))),
            };
            // Return the committee state.
            (
                Plaintext::from(Literal::Address(*validator)),
                Value::Plaintext(Plaintext::Struct(committee_state, Default::default())),
            )
        })
        .collect::<Vec<_>>();

    // Construct the bonded map.
    let bonded_map = cfg_iter!(next_stakers)
        .map(|(staker, (validator, microcredits))| {
            // Construct the bonded state.
            let bonded_state = indexmap! {
                validator_identifier => Plaintext::from(Literal::Address(*validator)),
                microcredits_identifier => Plaintext::from(Literal::U64(U64::new(*microcredits))),
            };
            // Return the bonded state.
            (
                Plaintext::from(Literal::Address(*staker)),
                Value::Plaintext(Plaintext::Struct(bonded_state, Default::default())),
            )
        })
        .collect::<Vec<_>>();

    // Construct the delegated map.
    let delegated_map = cfg_iter!(next_delegated)
        .map(|(delegatee, microcredits)| {
            (
                Plaintext::from(Literal::Address(*delegatee)),
                Value::Plaintext(Plaintext::Literal(Literal::U64(U64::new(*microcredits)), Default::default())),
            )
        })
        .collect::<Vec<_>>();

    (committee_map, bonded_map, delegated_map)
}

/// Returns the withdraw map, given the withdrawal addresses.
pub fn to_next_withdraw_map<N: Network>(
    withdrawal_addresses: &IndexMap<Address<N>, Address<N>>,
) -> Vec<(Plaintext<N>, Value<N>)> {
    cfg_iter!(withdrawal_addresses)
        .map(|(staker, withdraw_address)| {
            (
                Plaintext::from(Literal::Address(*staker)),
                Value::Plaintext(Plaintext::Literal(Literal::Address(*withdraw_address), Default::default())),
            )
        })
        .collect::<Vec<_>>()
}

type StakingMapping<N> = Vec<(Plaintext<N>, Value<N>)>;

#[derive(Clone)]
pub(crate) struct StakingMappings<N: Network> {
    pub committee: StakingMapping<N>,
    pub bonded: StakingMapping<N>,
    pub delegated: StakingMapping<N>,
}

impl<N: Network> Default for StakingMappings<N> {
    fn default() -> Self {
        Self { committee: Vec::new(), bonded: Vec::new(), delegated: Vec::new() }
    }
}

pub(crate) struct TransparentStakes<N: Network> {
    pub members: IndexMap<Address<N>, (u64, bool, u8)>,
    /// Native bonds keyed by legacy owner addresses or transparent staking aliases.
    stakers: IndexMap<Address<N>, (Address<N>, u64)>,
    pub aliases: IndexMap<Address<N>, TAddress>,
}

pub(crate) fn transparent_staker_key<N: Network>(address: TAddress) -> Plaintext<N> {
    staking_address_key(address.as_bytes())
}

/// Encodes a native staking identity as a tagged 65-byte mapping key.
/// Legacy addresses use tag zero and trailing zero padding.
pub(crate) fn mixed_staker_key<N: Network>(address: BuiltinAddress<N>) -> Result<Plaintext<N>> {
    match address {
        BuiltinAddress::Transparent(address) => Ok(transparent_staker_key(address)),
        BuiltinAddress::Legacy(address) => {
            let mut bytes = [0; TAddress::SIZE_IN_BYTES];
            let mut payload = &mut bytes[1..1 + Address::<N>::size_in_bytes()];
            address.write_le(&mut payload)?;
            ensure!(payload.is_empty(), "Invalid legacy staking address length");
            Ok(staking_address_key(&bytes))
        }
    }
}

fn staking_address_key<N: Network>(bytes: &[u8; TAddress::SIZE_IN_BYTES]) -> Plaintext<N> {
    let bytes = bytes.iter().map(|&byte| Plaintext::from(Literal::U8(U8::new(byte)))).collect();
    Plaintext::Array(bytes, Default::default())
}

/// Decodes a canonical native staking identity.
pub(crate) fn mixed_staker_address<N: Network>(key: &Plaintext<N>) -> Result<BuiltinAddress<N>> {
    let bytes = staking_address_bytes(key)?;
    if bytes[0] != 0 {
        return Ok(BuiltinAddress::Transparent(TAddress::try_from(bytes)?));
    }

    let (payload, padding) = bytes[1..].split_at(Address::<N>::size_in_bytes());
    let address = Address::<N>::read_le(payload)?;
    ensure!(
        address.to_bytes_le()?.as_slice() == payload && padding.iter().all(|&byte| byte == 0),
        "Noncanonical legacy staking address"
    );
    Ok(BuiltinAddress::Legacy(address))
}

fn staking_address_bytes<N: Network>(key: &Plaintext<N>) -> Result<[u8; TAddress::SIZE_IN_BYTES]> {
    let Plaintext::Array(elements, _) = key else {
        bail!("Native staking address must be a byte array");
    };
    let elements = <&[Plaintext<N>; TAddress::SIZE_IN_BYTES]>::try_from(elements.as_slice())?;
    let mut bytes = [0; TAddress::SIZE_IN_BYTES];
    for (byte, element) in bytes.iter_mut().zip(elements) {
        let Plaintext::Literal(Literal::U8(value), _) = element else {
            bail!("Native staking address contains a non-byte value");
        };
        *byte = **value;
    }
    Ok(bytes)
}

fn transparent_staker_address<N: Network>(key: &Plaintext<N>) -> Result<TAddress> {
    TAddress::try_from(staking_address_bytes(key)?)
}

impl<N: Network> TransparentStakes<N> {
    pub(crate) fn read<F: FinalizeStorage<N>>(store: &FinalizeStore<N, F>, allow_legacy_stakers: bool) -> Result<Self> {
        let program = super::super::builtin::CREDITS_T_PROGRAM_ID.parse()?;
        Self::from_mappings(
            StakingMappings {
                committee: store.get_mapping_speculative(program, "committee".parse()?)?,
                bonded: store.get_mapping_speculative(program, "bonded".parse()?)?,
                delegated: store.get_mapping_speculative(program, "delegated".parse()?)?,
            },
            allow_legacy_stakers,
        )
    }

    fn from_mappings(mappings: StakingMappings<N>, allow_legacy_stakers: bool) -> Result<Self> {
        let validator_identifier = Identifier::from_str("validator")?;
        let microcredits_identifier = Identifier::from_str("microcredits")?;
        let is_open_identifier = Identifier::from_str("is_open")?;
        let commission_identifier = Identifier::from_str("commission")?;
        let mut aliases = IndexMap::new();
        let mut typed_addresses = HashMap::new();
        let mut alias_for = |address: TAddress| -> Result<Address<N>> {
            if let Some(&alias) = typed_addresses.get(&address) {
                return Ok(alias);
            }
            let alias = Committee::t_member_alias(&address)?;
            ensure!(
                aliases.insert(alias, address).is_none_or(|previous| previous == address),
                "Transparent staking address alias collision"
            );
            typed_addresses.insert(address, alias);
            Ok(alias)
        };

        let mut delegated = IndexMap::with_capacity(mappings.delegated.len());
        for (key, value) in mappings.delegated {
            let validator = alias_for(transparent_staker_address(&key)?)?;
            let Value::Plaintext(Plaintext::Literal(Literal::U64(stake), _)) = value else {
                bail!("Invalid transparent delegated stake");
            };
            ensure!(delegated.insert(validator, *stake).is_none(), "Duplicate transparent delegated stake");
        }

        let mut stakers = IndexMap::with_capacity(mappings.bonded.len());
        let mut bonded_totals = IndexMap::<Address<N>, u64>::new();
        let mut legacy_stakers = Vec::new();
        for (key, value) in mappings.bonded {
            let staker = match mixed_staker_address(&key)? {
                BuiltinAddress::Transparent(address) => alias_for(address)?,
                BuiltinAddress::Legacy(address) => {
                    ensure!(allow_legacy_stakers, "Legacy delegation to a transparent validator is inactive");
                    legacy_stakers.push(address);
                    address
                }
            };
            let Value::Plaintext(Plaintext::Struct(state, _)) = value else {
                bail!("Invalid transparent bond state");
            };
            let validator = state.get(&validator_identifier).ok_or_else(|| anyhow::anyhow!("Missing validator"))?;
            let validator = alias_for(transparent_staker_address(validator)?)?;
            let Some(Plaintext::Literal(Literal::U64(stake), _)) = state.get(&microcredits_identifier) else {
                bail!("Invalid transparent bonded stake");
            };
            ensure!(**stake > 0, "Transparent bonded stake must be positive");
            ensure!(stakers.insert(staker, (validator, **stake)).is_none(), "Duplicate transparent staker");
            let total = bonded_totals.entry(validator).or_default();
            *total =
                total.checked_add(**stake).ok_or_else(|| anyhow::anyhow!("Transparent delegated stake overflow"))?;
        }
        ensure!(
            bonded_totals.len() == delegated.values().filter(|&&stake| stake != 0).count()
                && bonded_totals.iter().all(|(validator, stake)| delegated.get(validator) == Some(stake)),
            "Transparent bonded and delegated totals differ"
        );

        let mut members = IndexMap::with_capacity(mappings.committee.len());
        for (key, value) in mappings.committee {
            let validator = alias_for(transparent_staker_address(&key)?)?;
            let Value::Plaintext(Plaintext::Struct(state, _)) = value else {
                bail!("Invalid transparent committee state");
            };
            let Some(Plaintext::Literal(Literal::Boolean(is_open), _)) = state.get(&is_open_identifier) else {
                bail!("Missing transparent validator open flag");
            };
            let Some(Plaintext::Literal(Literal::U8(commission), _)) = state.get(&commission_identifier) else {
                bail!("Missing transparent validator commission");
            };
            let stake =
                delegated.get(&validator).ok_or_else(|| anyhow::anyhow!("Missing transparent validator stake"))?;
            ensure!(
                members.insert(validator, (*stake, **is_open, **commission)).is_none(),
                "Duplicate transparent validator"
            );
        }
        ensure!(
            legacy_stakers.iter().all(|address| !aliases.contains_key(address)),
            "Legacy and transparent staking identities collide"
        );
        members.sort_by_cached_key(|alias, _| aliases[alias]);
        stakers.sort_by_cached_key(|address, _| match aliases.get(address) {
            Some(transparent) => (Some(*transparent), None),
            None => (None, Some(address.to_x_coordinate())),
        });
        Ok(Self { members, stakers, aliases })
    }

    pub(crate) fn has_reward_state(&self, allow_legacy_stakers: bool) -> bool {
        !self.members.is_empty() || (allow_legacy_stakers && !self.stakers.is_empty())
    }

    pub(crate) fn union_committee(
        &self,
        round: u64,
        mut legacy: IndexMap<Address<N>, (u64, bool, u8)>,
    ) -> Result<Committee<N>> {
        self.ensure_disjoint(legacy.keys())?;
        legacy.sort_by_cached_key(|address, _| address.to_x_coordinate());
        legacy.extend(self.members.iter().map(|(alias, member)| (*alias, *member)));
        let witnesses = self.members.keys().map(|alias| (*alias, self.aliases[alias])).collect();
        Committee::new_with_t_members(round, legacy, witnesses)
    }

    pub(crate) fn union_stakers(
        &self,
        mut legacy: IndexMap<Address<N>, (Address<N>, u64)>,
    ) -> Result<IndexMap<Address<N>, (Address<N>, u64)>> {
        self.ensure_disjoint(legacy.keys().chain(legacy.values().map(|(validator, _)| validator)))?;
        legacy.sort_by_cached_key(|address, _| address.to_x_coordinate());
        for (&address, &bond) in &self.stakers {
            ensure!(legacy.insert(address, bond).is_none(), "Legacy staker '{address}' has bonds in both pools");
        }
        Ok(legacy)
    }

    pub(crate) fn ensure_disjoint<'a>(&self, mut legacy: impl Iterator<Item = &'a Address<N>>) -> Result<()> {
        ensure!(
            !legacy.any(|address| self.aliases.contains_key(address)),
            "Legacy and transparent staking identities collide"
        );
        Ok(())
    }
}

pub(crate) fn transparent_stake_aliases<N: Network, F: FinalizeStorage<N>>(
    store: &FinalizeStore<N, F>,
) -> Result<IndexMap<Address<N>, TAddress>> {
    Ok(TransparentStakes::read(store, true)?.aliases)
}

pub(crate) fn legacy_stake_contains_alias<N: Network, F: FinalizeStorage<N>>(
    store: &FinalizeStore<N, F>,
    alias: &Address<N>,
) -> Result<bool> {
    let key = Plaintext::from(Literal::Address(*alias));
    for mapping in ["committee", "bonded", "delegated"] {
        if store.get_value_speculative(ProgramID::credits(), mapping.parse()?, &key)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn mixed_legacy_stake_exists<N: Network, F: FinalizeStorage<N>>(
    store: &FinalizeStore<N, F>,
    address: Address<N>,
) -> Result<bool> {
    let program = super::super::builtin::CREDITS_T_PROGRAM_ID.parse()?;
    let key = mixed_staker_key(BuiltinAddress::Legacy(address))?;
    for mapping in ["bonded", "withdraw", "unbonding"] {
        if store.get_value_speculative(program, mapping.parse()?, &key)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn split_mixed_staking_mappings<N: Network>(
    committee: &Committee<N>,
    stakers: &IndexMap<Address<N>, (Address<N>, u64)>,
    delegated: &IndexMap<Address<N>, u64>,
    aliases: &IndexMap<Address<N>, TAddress>,
) -> Result<(StakingMappings<N>, StakingMappings<N>)> {
    let is_open_identifier = Identifier::from_str("is_open")?;
    let commission_identifier = Identifier::from_str("commission")?;
    let validator_identifier = Identifier::from_str("validator")?;
    let microcredits_identifier = Identifier::from_str("microcredits")?;
    let legacy_key = |address| Plaintext::from(Literal::Address(address));
    let credits = |amount| Value::from(Literal::U64(U64::new(amount)));
    let mut legacy = StakingMappings::default();
    let mut transparent = StakingMappings::default();

    for (alias, (_, is_open, commission)) in committee.members() {
        let state = indexmap! {
            is_open_identifier => Plaintext::from(Literal::Boolean(Boolean::new(*is_open))),
            commission_identifier => Plaintext::from(Literal::U8(U8::new(*commission))),
        };
        let value = Value::Plaintext(Plaintext::Struct(state, Default::default()));
        match committee.t_members().get(alias) {
            Some(address) => transparent.committee.push((transparent_staker_key(*address), value)),
            None => legacy.committee.push((legacy_key(*alias), value)),
        }
    }

    for (staker, (validator, amount)) in stakers {
        let (pool, staker_key, validator_key) = match (aliases.get(staker), aliases.get(validator)) {
            (None, None) => (&mut legacy, legacy_key(*staker), legacy_key(*validator)),
            (Some(staker), Some(validator)) => {
                (&mut transparent, transparent_staker_key(*staker), transparent_staker_key(*validator))
            }
            (None, Some(validator)) => (
                &mut transparent,
                mixed_staker_key(BuiltinAddress::Legacy(*staker))?,
                transparent_staker_key(*validator),
            ),
            (Some(_), None) => bail!("Transparent staker belongs to a legacy validator"),
        };
        let state = indexmap! {
            validator_identifier => validator_key,
            microcredits_identifier => Plaintext::from(Literal::U64(U64::new(*amount))),
        };
        pool.bonded.push((staker_key, Value::Plaintext(Plaintext::Struct(state, Default::default()))));
    }

    let (mut legacy_delegated, mut transparent_delegated) = (IndexMap::new(), IndexMap::new());
    for (validator, amount) in delegated {
        match aliases.get(validator) {
            Some(address) => transparent_delegated.insert(*address, *amount),
            None => legacy_delegated.insert(*validator, *amount),
        };
    }
    legacy_delegated.sort_by_cached_key(|address, _| address.to_x_coordinate());
    transparent_delegated.sort_keys();
    legacy.delegated =
        legacy_delegated.into_iter().map(|(address, amount)| (legacy_key(address), credits(amount))).collect();
    transparent.delegated = transparent_delegated
        .into_iter()
        .map(|(address, amount)| (transparent_staker_key(address), credits(amount)))
        .collect();

    Ok((legacy, transparent))
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use crate::vm::TestRng;
    use snarkvm_ledger_committee::{MIN_DELEGATOR_STAKE, MIN_VALIDATOR_STAKE};

    use rand::{CryptoRng, RngExt};

    /// Returns the stakers, given the map of `(validator, (microcredits, is_open, commission))` entries.
    /// This method simulates the existence of delegators for the members.
    pub(crate) fn to_stakers<N: Network, R: CryptoRng>(
        members: &IndexMap<Address<N>, (u64, bool, u8)>,
        rng: &mut R,
    ) -> IndexMap<Address<N>, (Address<N>, u64)> {
        members
            .into_iter()
            .flat_map(|(validator, (microcredits, _, _))| {
                // Keep a tally of the remaining microcredits.
                let remaining_microcredits = microcredits.saturating_sub(MIN_VALIDATOR_STAKE);
                // Set the staker amount to `MIN_DELEGATOR_STAKE` microcredits.
                let staker_amount = MIN_DELEGATOR_STAKE;
                // Determine the number of iterations.
                let num_iterations = (remaining_microcredits / staker_amount).saturating_sub(1);

                // Construct the map of stakers.
                let rngs = (0..num_iterations).map(|_| TestRng::from_seed(rng.random())).collect::<Vec<_>>();
                let mut stakers: IndexMap<_, _> = cfg_into_iter!(rngs)
                    .map(|mut rng| {
                        // Sample a random staker.
                        let staker = Address::<N>::new(rng.random());
                        // Output the staker.
                        (staker, (*validator, staker_amount))
                    })
                    .collect();

                // Insert the validator.
                stakers.insert(*validator, (*validator, MIN_VALIDATOR_STAKE));

                // Insert the last staker.
                let final_amount = remaining_microcredits.saturating_sub(num_iterations * staker_amount);
                if final_amount > 0 {
                    let staker = Address::<N>::new(rng.random());
                    stakers.insert(staker, (*validator, final_amount));
                }
                // Return the stakers.
                stakers
            })
            .collect()
    }

    /// Returns the validator delegation totals, given the map of `(validator, (microcredits, is_open, commission))` entries.
    /// This method simulates the existence of delegators for the members.
    pub(crate) fn to_delegations<N: Network>(
        members: &IndexMap<Address<N>, (u64, bool, u8)>,
    ) -> IndexMap<Address<N>, u64> {
        members.into_iter().map(|(validator, (microcredits, _, _))| (*validator, *microcredits)).collect()
    }

    /// Returns the withdrawal addresses, given the stakers.
    /// This method simulates the existence of unique withdrawal addresses for the stakers.
    pub(crate) fn to_withdraw_addresses<N: Network, R: CryptoRng>(
        stakers: &IndexMap<Address<N>, (Address<N>, u64)>,
        rng: &mut R,
    ) -> IndexMap<Address<N>, Address<N>> {
        stakers
            .into_iter()
            .map(|(staker, _)| {
                // Sample a random withdraw address.
                let withdraw_address = Address::<N>::new(rng.random());
                // Return the withdraw address.
                (*staker, withdraw_address)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::prelude::TestRng;

    #[allow(unused_imports)]
    use rayon::prelude::*;
    use std::str::FromStr;

    /// Returns the committee map, given the map of `(validator, (microcredits, is_open, commission))` entries.
    fn to_committee_map<N: Network>(members: &IndexMap<Address<N>, (u64, bool, u8)>) -> Vec<(Plaintext<N>, Value<N>)> {
        members
            .par_iter()
            .map(|(validator, (_, is_open, commission))| {
                let is_open = Boolean::<N>::new(*is_open);
                let commission = U8::<N>::new(*commission);
                (
                    Plaintext::from(Literal::Address(*validator)),
                    Value::from_str(&format!("{{ is_open: {is_open}, commission: {commission} }}")).unwrap(),
                )
            })
            .collect()
    }

    /// Returns the delegated map, given the map of `(validator, (microcredits, is_open, commission))` entries.
    fn to_delegated_map<N: Network>(members: &IndexMap<Address<N>, (u64, bool, u8)>) -> Vec<(Plaintext<N>, Value<N>)> {
        members
            .par_iter()
            .map(|(validator, (microcredits, _, _))| {
                (
                    Plaintext::from(Literal::Address(*validator)),
                    Value::Plaintext(Plaintext::Literal(Literal::U64(U64::new(*microcredits)), Default::default())),
                )
            })
            .collect()
    }

    /// Returns the bonded map, given the staker, validator and microcredits.
    fn to_bonded_map<N: Network>(stakers: &IndexMap<Address<N>, (Address<N>, u64)>) -> Vec<(Plaintext<N>, Value<N>)> {
        // Prepare the identifiers.
        let validator_identifier = Identifier::from_str("validator").expect("Failed to parse 'validator'");
        let microcredits_identifier = Identifier::from_str("microcredits").expect("Failed to parse 'microcredits'");

        stakers
            .par_iter()
            .map(|(staker, (validator, microcredits))| {
                // Construct the bonded state.
                let bonded_state = indexmap! {
                    validator_identifier => Plaintext::from(Literal::Address(*validator)),
                    microcredits_identifier => Plaintext::from(Literal::U64(U64::new(*microcredits))),
                };
                // Return the bonded state.
                (
                    Plaintext::from(Literal::Address(*staker)),
                    Value::Plaintext(Plaintext::Struct(bonded_state, Default::default())),
                )
            })
            .collect()
    }

    /// Returns the withdrawal addresses given the withdraw map from finalize storage.
    pub fn withdraw_map_to_withdrawal_addresses<N: Network>(
        withdraw_map: Vec<(Plaintext<N>, Value<N>)>,
    ) -> Result<IndexMap<Address<N>, Address<N>>> {
        // Convert the given key and value into a staker entry.
        let convert = |key, value| {
            // Extract the staker from the key.
            let staker = match key {
                Plaintext::Literal(Literal::Address(address), _) => address,
                _ => bail!("Invalid withdraw key (missing staker) - {key}"),
            };

            // Extract the withdrawal address from the value.
            let withdrawal_address = match value {
                Value::Plaintext(Plaintext::Literal(Literal::Address(address), _)) => address,
                _ => bail!("Invalid withdraw value (missing address) - {key}"),
            };

            Ok((staker, withdrawal_address))
        };

        // Convert the withdraw map into withdrawal addresses.
        withdraw_map.into_iter().map(|(key, value)| convert(key, value)).collect::<Result<IndexMap<_, _>>>()
    }

    #[test]
    fn test_committee_and_delegated_maps_into_committee() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee_for_round_and_size(1, 25, rng);

        // Initialize the committee map.
        let committee_map = to_committee_map(committee.members());

        // Initialize the delegated map.
        let delegated_map = to_delegated_map(committee.members());

        // Start a timer.
        let timer = std::time::Instant::now();
        // Convert the committee map into a committee.
        let candidate_committee =
            committee_and_delegated_maps_into_committee(committee.starting_round(), committee_map, delegated_map)
                .unwrap();
        println!("committee_and_delegated_maps_into_committee: {}ms", timer.elapsed().as_millis());
        assert_eq!(candidate_committee, committee);
    }

    #[cfg(feature = "dev-network")]
    #[test]
    fn test_mixed_staking_rewards_preserve_origins_and_predelegations() -> Result<()> {
        use crate::vm::staking_rewards;
        use rand::RngExt;
        use snarkvm_ledger_committee::{MIN_DELEGATOR_STAKE, MIN_VALIDATOR_STAKE};

        type N = console::network::MainnetV0;
        let mut rng = TestRng::default();
        let legacy_a = Address::<N>::new(rng.random());
        let legacy_b = Address::<N>::new(rng.random());
        let transparent = |byte| {
            let mut bytes = [byte; TAddress::SIZE_IN_BYTES];
            bytes[0] = 1;
            TAddress::try_from(bytes)
        };
        let t_validator = transparent(1)?;
        let t_other = transparent(2)?;
        let t_staker = transparent(3)?;
        let t_future = transparent(4)?;
        let t_waiting = transparent(5)?;
        let validator = Committee::<N>::t_member_alias(&t_validator)?;
        let other = Committee::<N>::t_member_alias(&t_other)?;
        let staker = Committee::<N>::t_member_alias(&t_staker)?;
        let future = Committee::<N>::t_member_alias(&t_future)?;
        let waiting = Committee::<N>::t_member_alias(&t_waiting)?;
        let self_stake = 100_000_000;
        let delegated = MIN_VALIDATOR_STAKE - self_stake;
        let bond = |validator, amount| -> Result<Value<N>> {
            Ok(Value::Plaintext(Plaintext::Struct(
                indexmap! {
                    "validator".parse()? => transparent_staker_key(validator),
                    "microcredits".parse()? => Plaintext::from(Literal::U64(U64::new(amount))),
                },
                Default::default(),
            )))
        };
        let credits = |amount| Value::<N>::from(Literal::U64(U64::new(amount)));
        let raw = StakingMappings::<N> {
            committee: vec![
                (transparent_staker_key(t_other), "{ is_open: false, commission: 0u8 }".parse()?),
                (transparent_staker_key(t_validator), "{ is_open: true, commission: 10u8 }".parse()?),
            ],
            bonded: vec![
                (transparent_staker_key(t_waiting), bond(t_future, MIN_DELEGATOR_STAKE)?),
                (transparent_staker_key(t_other), bond(t_other, MIN_VALIDATOR_STAKE)?),
                (transparent_staker_key(t_staker), bond(t_validator, delegated)?),
                (transparent_staker_key(t_validator), bond(t_validator, self_stake)?),
            ],
            delegated: vec![
                (transparent_staker_key(t_other), credits(MIN_VALIDATOR_STAKE)),
                (transparent_staker_key(t_future), credits(MIN_DELEGATOR_STAKE)),
                (transparent_staker_key(t_validator), credits(MIN_VALIDATOR_STAKE)),
                (transparent_staker_key(transparent(6)?), credits(0)),
            ],
        };
        let transparent = TransparentStakes::from_mappings(raw, false)?;
        let legacy_members = indexmap! {
            legacy_b => (MIN_VALIDATOR_STAKE, true, 0),
            legacy_a => (MIN_VALIDATOR_STAKE, true, 0),
        };
        let legacy_stakers = indexmap! {
            legacy_b => (legacy_b, MIN_VALIDATOR_STAKE),
            legacy_a => (legacy_a, MIN_VALIDATOR_STAKE),
        };
        let committee = transparent.union_committee(10, legacy_members)?;
        assert_eq!(committee.total_stake(), 4 * MIN_VALIDATOR_STAKE);
        assert_eq!(committee.t_members().iter().collect::<Vec<_>>(), [(&validator, &t_validator), (&other, &t_other),]);

        let current_stakers = transparent.union_stakers(legacy_stakers)?;
        ensure_stakers_matches(&committee, &current_stakers)?;
        let rewarded = staking_rewards(&current_stakers, &committee, 400_000_000);
        assert_eq!(rewarded[&legacy_a], (legacy_a, MIN_VALIDATOR_STAKE + 100_000_000));
        assert_eq!(rewarded[&validator], (validator, self_stake + 10_000_900));
        assert_eq!(rewarded[&staker], (validator, delegated + 89_999_100));
        assert_eq!(rewarded[&waiting], (future, MIN_DELEGATOR_STAKE));

        let next_delegated = to_next_delegated(&rewarded);
        let next_committee = to_next_committee(&committee, 12, &next_delegated)?;
        assert_eq!(next_committee.t_members(), committee.t_members());
        assert!(next_committee.members().keys().eq(committee.members().keys()));
        let (legacy, transparent_maps) =
            split_mixed_staking_mappings(&next_committee, &rewarded, &next_delegated, &transparent.aliases)?;
        assert_eq!(bonded_map_into_stakers(legacy.bonded)?.len(), 2);
        let reparsed = TransparentStakes::from_mappings(transparent_maps, false)?;
        assert_eq!(reparsed.stakers[&waiting], (future, MIN_DELEGATOR_STAKE));
        assert_eq!(reparsed.stakers[&staker], (validator, delegated + 89_999_100));
        assert_eq!(reparsed.members[&validator], (MIN_VALIDATOR_STAKE + 100_000_000, true, 10));
        assert!(!reparsed.members.contains_key(&future));

        assert!(transparent.union_stakers(indexmap! { staker => (legacy_a, MIN_DELEGATOR_STAKE) }).is_err());
        assert!(transparent.union_stakers(indexmap! { legacy_a => (future, MIN_DELEGATOR_STAKE) }).is_err());
        Ok(())
    }

    #[cfg(feature = "dev-network")]
    #[test]
    fn test_legacy_delegator_earns_commission_adjusted_transparent_rewards() -> Result<()> {
        use crate::vm::{staking_rewards, staking_rewards_historical_mapping};
        use rand::RngExt;
        use snarkvm_ledger_committee::MIN_VALIDATOR_STAKE;

        type N = console::network::MainnetV0;
        let rng = &mut TestRng::fixed(1200);
        let legacy_staker = Address::<N>::new(rng.random());
        let t_validator = TAddress::try_from([1; TAddress::SIZE_IN_BYTES])?;
        let t_staker = TAddress::try_from([2; TAddress::SIZE_IN_BYTES])?;
        let validator = Committee::<N>::t_member_alias(&t_validator)?;
        let staker = Committee::<N>::t_member_alias(&t_staker)?;
        let self_stake = MIN_VALIDATOR_STAKE / 2;
        let delegation = MIN_VALIDATOR_STAKE / 4;
        let validator_key = transparent_staker_key(t_validator);
        let legacy_key = mixed_staker_key(BuiltinAddress::Legacy(legacy_staker))?;
        let bond = |amount| -> Result<Value<N>> {
            Ok(Value::from(Plaintext::Struct(
                indexmap! {
                    "validator".parse()? => validator_key.clone(),
                    "microcredits".parse()? => Plaintext::from(Literal::U64(U64::new(amount))),
                },
                Default::default(),
            )))
        };
        let mut raw = StakingMappings {
            committee: vec![(validator_key.clone(), "{ is_open: true, commission: 20u8 }".parse()?)],
            bonded: vec![
                (validator_key.clone(), bond(self_stake)?),
                (legacy_key.clone(), bond(delegation)?),
                (transparent_staker_key(t_staker), bond(delegation)?),
            ],
            delegated: vec![(validator_key.clone(), Value::from(Literal::U64(U64::new(MIN_VALIDATOR_STAKE))))],
        };
        let transparent = TransparentStakes::from_mappings(raw.clone(), true)?;
        assert!(TransparentStakes::from_mappings(raw.clone(), false).is_err());
        raw.bonded.reverse();
        let reversed = TransparentStakes::from_mappings(raw.clone(), true)?;
        assert!(transparent.stakers.keys().eq(reversed.stakers.keys()));
        assert_eq!(transparent.stakers, reversed.stakers);

        let legacy_members: IndexMap<_, _> =
            (0..3).map(|_| (Address::new(rng.random()), (MIN_VALIDATOR_STAKE, true, 0))).collect();
        let legacy_stakers: IndexMap<_, _> =
            legacy_members.keys().map(|address| (*address, (*address, MIN_VALIDATOR_STAKE))).collect();
        assert!(transparent.union_stakers(indexmap! { legacy_staker => (legacy_staker, delegation) }).is_err());
        let mut collision = raw.clone();
        let colliding_key = mixed_staker_key(BuiltinAddress::Legacy(validator))?;
        for (key, _) in &mut collision.bonded {
            if *key == legacy_key {
                *key = colliding_key;
                break;
            }
        }
        assert!(TransparentStakes::from_mappings(collision, true).is_err());

        let committee = transparent.union_committee(10, legacy_members.clone())?;
        assert_eq!(committee.total_stake(), 4 * MIN_VALIDATOR_STAKE);
        let current_stakers = transparent.union_stakers(legacy_stakers.clone())?;
        assert_eq!(current_stakers.len(), 6);
        ensure_stakers_matches(&committee, &current_stakers)?;

        let rewarded = staking_rewards(&current_stakers, &committee, 400_000_000);
        let rewards = staking_rewards_historical_mapping(&current_stakers, &rewarded);
        assert_eq!(rewards[&legacy_staker], (validator, 20_000_000));
        assert_eq!(rewards[&staker], (validator, 20_000_000));
        assert_eq!(rewards[&validator], (validator, 60_000_000));
        let next_delegated = to_next_delegated(&rewarded);
        let next_committee = to_next_committee(&committee, 12, &next_delegated)?;
        let (legacy, native) =
            split_mixed_staking_mappings(&next_committee, &rewarded, &next_delegated, &transparent.aliases)?;
        assert_eq!(bonded_map_into_stakers(legacy.bonded)?.len(), 3);
        assert!(native.bonded.contains(&(legacy_key.clone(), bond(delegation + 20_000_000)?)));
        assert_eq!(
            TransparentStakes::from_mappings(native, true)?.members[&validator].0,
            MIN_VALIDATOR_STAKE + 100_000_000
        );

        raw.committee.clear();
        raw.bonded.retain(|(key, _)| key != &transparent_staker_key(t_validator));
        raw.delegated[0].1 = Value::from(Literal::U64(U64::new(2 * delegation)));
        let orphaned = TransparentStakes::from_mappings(raw.clone(), true)?;
        assert!(orphaned.has_reward_state(true));
        assert!(!orphaned.has_reward_state(false));
        let committee = orphaned.union_committee(14, legacy_members)?;
        let current_stakers = orphaned.union_stakers(legacy_stakers)?;
        ensure_stakers_matches(&committee, &current_stakers)?;
        let rewarded = staking_rewards(&current_stakers, &committee, 400_000_000);
        let next_delegated = to_next_delegated(&rewarded);
        let next_committee = to_next_committee(&committee, 16, &next_delegated)?;
        let (_, native) = split_mixed_staking_mappings(&next_committee, &rewarded, &next_delegated, &orphaned.aliases)?;
        assert!(native.committee.is_empty());
        assert_eq!(native.bonded.len(), raw.bonded.len());
        assert!(raw.bonded.iter().all(|bond| native.bonded.contains(bond)));
        assert_eq!(native.delegated, raw.delegated);
        Ok(())
    }

    #[test]
    fn test_mixed_staker_key_is_canonical() -> Result<()> {
        use rand::RngExt;

        type N = console::network::MainnetV0;
        let address = Address::<N>::new(TestRng::fixed(33).random());
        let legacy = BuiltinAddress::Legacy(address);
        let key = mixed_staker_key(legacy)?;
        let mut bytes = [0; TAddress::SIZE_IN_BYTES];
        let payload_end = 1 + Address::<N>::size_in_bytes();
        bytes[1..payload_end].copy_from_slice(&address.to_bytes_le()?);
        assert_eq!(staking_address_bytes(&key)?, bytes);
        assert_eq!(mixed_staker_address(&key)?, legacy);

        for tag in [1, 2] {
            let transparent = TAddress::try_from([tag; TAddress::SIZE_IN_BYTES])?;
            assert_eq!(
                mixed_staker_key::<N>(BuiltinAddress::Transparent(transparent))?,
                transparent_staker_key(transparent)
            );
            assert_eq!(
                mixed_staker_address(&transparent_staker_key::<N>(transparent))?,
                BuiltinAddress::Transparent(transparent)
            );
        }
        assert!(mixed_staker_address(&staking_address_key::<N>(&[u8::MAX; TAddress::SIZE_IN_BYTES])).is_err());
        assert!(mixed_staker_address(&Plaintext::<N>::from(Literal::Address(address))).is_err());
        bytes[payload_end] = 1;
        assert!(mixed_staker_address(&staking_address_key::<N>(&bytes)).is_err());
        bytes[payload_end] = 0;
        bytes[1..payload_end].fill(u8::MAX);
        assert!(mixed_staker_address(&staking_address_key::<N>(&bytes)).is_err());
        let Plaintext::Array(mut elements, cache) = key else { bail!("Expected array key") };
        elements[7] = Plaintext::from(Literal::U64(U64::new(0)));
        assert!(mixed_staker_address(&Plaintext::Array(elements.clone(), cache.clone())).is_err());
        elements.truncate(TAddress::SIZE_IN_BYTES - 1);
        assert!(mixed_staker_address(&Plaintext::Array(elements, cache)).is_err());
        Ok(())
    }

    #[test]
    fn test_bonded_map_into_stakers() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee_for_round_and_size(1, 25, rng);
        // Convert the committee into stakers.
        let expected_stakers = crate::committee::test_helpers::to_stakers(committee.members(), rng);
        // Initialize the bonded map.
        let bonded_map = to_bonded_map(&expected_stakers);

        // Start a timer.
        let timer = std::time::Instant::now();
        // Convert the bonded map into stakers.
        let candidate_stakers = bonded_map_into_stakers(bonded_map).unwrap();
        println!("bonded_map_into_stakers: {}ms", timer.elapsed().as_millis());
        assert_eq!(candidate_stakers.len(), expected_stakers.len());
        assert_eq!(candidate_stakers, expected_stakers);
    }

    #[test]
    fn test_ensure_stakers_matches() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee_for_round_and_size(1, 25, rng);
        // Convert the committee into stakers.
        let stakers = crate::committee::test_helpers::to_stakers(committee.members(), rng);

        // Start a timer.
        let timer = std::time::Instant::now();
        // Ensure the stakers matches.
        let result = ensure_stakers_matches(&committee, &stakers);
        println!("ensure_stakers_matches: {}ms", timer.elapsed().as_millis());
        assert!(result.is_ok());
    }

    #[test]
    fn test_to_next_committee() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee_for_round_and_size(1, 25, rng);
        // Convert the committee into stakers.
        let _stakers = crate::committee::test_helpers::to_stakers(committee.members(), rng);
        // Convert the committee into delegations.
        let delegations = crate::committee::test_helpers::to_delegations(committee.members());

        // Start a timer.
        let timer = std::time::Instant::now();
        // Ensure the next committee matches the current committee.
        // Note: We can perform this check, in this specific case only, because we did not apply staking rewards.
        let next_committee = to_next_committee(&committee, committee.starting_round() + 1, &delegations).unwrap();
        println!("to_next_committee: {}ms", timer.elapsed().as_millis());
        assert_eq!(committee.starting_round() + 1, next_committee.starting_round());
        assert_eq!(committee.members(), next_committee.members());
    }

    #[test]
    fn test_to_next_committee_bonded_delegated_map() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee(rng);
        // Convert the committee into stakers.
        let stakers: IndexMap<Address<console::network::MainnetV0>, (Address<console::network::MainnetV0>, u64)> =
            crate::committee::test_helpers::to_stakers(committee.members(), rng);
        // Convert the committee into delegations.
        let delegations = crate::committee::test_helpers::to_delegations(committee.members());

        // Start a timer.
        let timer = std::time::Instant::now();
        // Ensure the next committee matches the current committee.
        // Note: We can perform this check, in this specific case only, because we did not apply staking rewards.
        let (committee_map, bonded_map, _) = to_next_committee_bonded_delegated_map(&committee, &stakers, &delegations);
        println!("to_next_committee_bonded_delegated_map: {}ms", timer.elapsed().as_millis());
        assert_eq!(committee_map, to_committee_map(committee.members()));
        assert_eq!(bonded_map, to_bonded_map(&stakers));
    }

    #[test]
    fn test_to_withdraw_map() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee(rng);
        // Convert the committee into stakers.
        let stakers = crate::committee::test_helpers::to_stakers(committee.members(), rng);

        // Construct the withdraw addresses.
        let withdrawal_addresses = crate::committee::test_helpers::to_withdraw_addresses(&stakers, rng);

        // Start a timer.
        let timer = std::time::Instant::now();
        // Ensure the withdrawal map is correct.
        let withdrawal_map = to_next_withdraw_map(&withdrawal_addresses);
        println!("to_next_withdraw_map: {}ms", timer.elapsed().as_millis());
        assert_eq!(withdrawal_addresses, withdraw_map_to_withdrawal_addresses(withdrawal_map).unwrap());
    }
}
