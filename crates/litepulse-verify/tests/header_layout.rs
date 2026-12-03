mod common;

use common::{block_fixture, fixed, header_wire, proof_fixture};
use litepulse_verify::header::{Error, Header};
use serde_json::{Value, json};

#[test]
fn pulsechain_mainnet_fork_counts() {
    const LONDON_BLOCK: u64 = 12_965_000;
    const PRIMORDIAL_PULSE_BLOCK: u64 = 17_233_000;
    const ETHEREUM_SHANGHAI: u64 = 1_681_338_455;
    const PULSECHAIN_SHANGHAI: u64 = 1_683_786_515;

    let fixture = proof_fixture();
    let mut fields = fixture["header"].clone();
    let base_fee = fields["baseFeePerGas"].clone();
    let withdrawals_root = fields["withdrawalsRoot"].clone();
    let cases = [
        (LONDON_BLOCK - 1, ETHEREUM_SHANGHAI, 15),
        (LONDON_BLOCK, ETHEREUM_SHANGHAI - 1, 16),
        (PRIMORDIAL_PULSE_BLOCK - 1, ETHEREUM_SHANGHAI, 17),
        (PRIMORDIAL_PULSE_BLOCK, PULSECHAIN_SHANGHAI - 1, 16),
        (PRIMORDIAL_PULSE_BLOCK, PULSECHAIN_SHANGHAI, 17),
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
                let expected_withdrawals = (count == 17).then(|| fixed(&withdrawals_root));
                assert_eq!(header.withdrawals_root(), expected_withdrawals);
            } else {
                assert_eq!(
                    decoded,
                    Err(Error::FieldCount),
                    "number {number}, time {timestamp}, count {count}"
                );
            }
        }
    }
}

#[test]
fn recorded_header_projections_match_rpc_fields() {
    let proof = proof_fixture();
    let block = block_fixture();
    for fields in [&proof["header"], &block["parent"]] {
        let wire = header_wire(fields);
        let header = Header::decode(&wire).expect("recorded PulseChain header");
        let number = u64::from_str_radix(
            fields["number"]
                .as_str()
                .expect("recorded block number")
                .trim_start_matches("0x"),
            16,
        )
        .expect("hex block number");
        assert_eq!(header.number(), number);
        assert_eq!(header.parent_hash(), fixed(&fields["parentHash"]));
        assert_eq!(header.state_root(), fixed(&fields["stateRoot"]));
        assert_eq!(
            header.transactions_root(),
            fixed(&fields["transactionsRoot"])
        );
        assert_eq!(header.receipts_root(), fixed(&fields["receiptsRoot"]));
        assert_eq!(
            header.withdrawals_root(),
            Some(fixed(&fields["withdrawalsRoot"]))
        );
    }
}
