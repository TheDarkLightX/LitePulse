//! Header field counts on PulseChain testnet v4. This test binary is its own
//! process, so it selects the testnet before decoding anything.

mod common;

use common::{header_wire, proof_fixture};
use litepulse_verify::{
    header::{Error, Header},
    network::{ETHEREUM_SHANGHAI_TIME, Network},
};
use serde_json::{Value, json};

#[test]
fn testnet_v4_fork_counts() {
    Network::PulseChainTestnetV4
        .select()
        .expect("this process follows the testnet");
    let network = Network::selected().params();
    let mainnet = Network::PulseChain.params();
    let fixture = proof_fixture();
    let mut fields = fixture["header"].clone();
    let base_fee = fields["baseFeePerGas"].clone();
    let withdrawals_root = fields["withdrawalsRoot"].clone();
    let primordial = network.primordial_pulse_block;
    let cases = [
        (network.london_block - 1, ETHEREUM_SHANGHAI_TIME, 15),
        (network.london_block, ETHEREUM_SHANGHAI_TIME - 1, 16),
        (primordial - 1, ETHEREUM_SHANGHAI_TIME, 17),
        // From the testnet's PrimordialPulse block, its own Shanghai time
        // applies; mainnet's schedule would still use Ethereum's here.
        (primordial, ETHEREUM_SHANGHAI_TIME, 16),
        (primordial, network.shanghai_time - 1, 16),
        (primordial, network.shanghai_time, 17),
        // Mainnet's schedule would expect 16 fields at this point.
        (mainnet.primordial_pulse_block, network.shanghai_time, 17),
    ];
    for (number, timestamp, expected_count) in cases {
        fields["number"] = json!(format!("0x{number:x}"));
        fields["timestamp"] = json!(format!("0x{timestamp:x}"));
        for count in 15..=18 {
            fields["baseFeePerGas"] = if count >= 16 {
                base_fee.clone()
            } else {
                Value::Null
            };
            fields["withdrawalsRoot"] = if count >= 17 {
                withdrawals_root.clone()
            } else {
                Value::Null
            };
            fields["blobGasUsed"] = if count >= 18 {
                json!("0x0")
            } else {
                Value::Null
            };
            let wire = header_wire(&fields);
            let decoded = Header::decode(&wire);
            if count == expected_count {
                let header = decoded.expect("header has its fork's field count");
                assert_eq!(header.number(), number);
            } else {
                assert_eq!(
                    decoded,
                    Err(Error::FieldCount),
                    "number {number}, time {timestamp}, count {count}"
                );
            }
        }
    }
    assert_eq!(
        Network::PulseChain.select(),
        Err(Network::PulseChainTestnetV4),
        "the selection cannot change once made"
    );
}
