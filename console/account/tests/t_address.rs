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

use snarkvm_console_account::{Address, FromBytes, Result, TAddress, ToBytes, bech32};
use snarkvm_console_network::MainnetV0;

const PUBLIC_KEY: &[u8; 1952] = include_bytes!("fixtures/ml-dsa-65-case-26.pk");
const ADDRESS: &str = "aleot1q9d0xeneuar4fmugelgq6q4064amnnv8wr4qfychepjlx0xvchrn6m0tjrx";

#[test]
fn nist_keygen_group_2_case_26() -> Result<()> {
    let address = TAddress::from_ml_dsa_65_public_key(PUBLIC_KEY)?;
    assert_eq!(address.to_string(), ADDRESS);
    assert_eq!(ADDRESS.parse::<TAddress>()?, address);
    assert_eq!(ADDRESS.to_ascii_uppercase().parse::<TAddress>()?.to_string(), ADDRESS);
    assert!(ADDRESS.parse::<Address<MainnetV0>>().is_err());
    assert!("aleo1wvgwnqvy46qq0zemj0k6sfp3zv0mp77rw97khvwuhac05yuwscxqmfyhwf".parse::<TAddress>().is_err());
    assert!(TAddress::from_ml_dsa_65_public_key(&PUBLIC_KEY[..1951]).is_err());
    assert!(TAddress::from_ml_dsa_65_public_key(&[0; 1953]).is_err());
    Ok(())
}

#[test]
fn standalone_bytes_and_framed_reads() -> Result<()> {
    let address: TAddress = ADDRESS.parse()?;
    let raw = address.to_bytes_le()?;
    assert_eq!(raw.len(), 33);
    assert_eq!(raw[0], 1);
    assert_eq!(TAddress::from_bytes_le(&raw)?, address);
    assert!(TAddress::from_bytes_le(&raw[..32]).is_err());
    let mut framed = raw.clone();
    framed.push(0xa5);
    assert!(TAddress::from_bytes_le(&framed).is_err());
    let mut stream = framed.as_slice();
    assert_eq!(TAddress::read_le(&mut stream)?, address);
    assert_eq!(stream, [0xa5]);
    let mut reserved_scheme = raw;
    reserved_scheme[0] = 2;
    assert!(TAddress::from_bytes_le(&reserved_scheme).is_err());
    Ok(())
}

#[test]
fn invalid_text_is_rejected() -> Result<()> {
    let bytes = ADDRESS.parse::<TAddress>()?.to_bytes_le()?;
    let hrp = bech32::Hrp::parse("aleot")?;
    let mut reserved_scheme = bytes.clone();
    reserved_scheme[0] = 2;
    for invalid in [
        // The checksum is valid, but the final data symbol has nonzero padding.
        "aleot1q9d0xeneuar4fmugelgq6q4064amnnv8wr4qfychepjlx0xvchrnmxel875".to_owned(),
        ADDRESS.replacen('q', "Q", 1),
        ADDRESS.replacen("tjrx", "tjry", 1),
        bech32::encode::<bech32::Bech32>(hrp, &bytes)?,
        bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse("aleoz")?, &bytes)?,
        bech32::encode::<bech32::Bech32m>(hrp, &bytes[..32])?,
        bech32::encode::<bech32::Bech32m>(hrp, &reserved_scheme)?,
    ] {
        assert!(invalid.parse::<TAddress>().is_err(), "{invalid}");
    }
    Ok(())
}

#[test]
fn serde_uses_the_canonical_text_and_fixed_binary_forms() -> Result<()> {
    let address: TAddress = ADDRESS.parse()?;
    assert_eq!(serde_json::to_value(address)?, ADDRESS);
    assert_eq!(serde_json::from_value::<TAddress>(serde_json::json!(ADDRESS))?, address);
    assert_eq!(bincode::serialize(&address)?, address.to_bytes_le()?);
    assert_eq!(bincode::deserialize::<TAddress>(&address.to_bytes_le()?)?, address);
    Ok(())
}
