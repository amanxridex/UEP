use std::fs;
use std::path::PathBuf;

use uep_core::error::ErrorCode;
use uep_core::protocol::CodecKind;
use uep_core::wire::{decode_envelope, encode_envelope, WireEnvelope, WireMessage};

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn conformance_exact_wire_vectors_and_malformed_rejection() {
    let ping = encode_envelope(
        &WireEnvelope {
            correlation_id: 7,
            msg: WireMessage::Ping { nonce: 42 },
        },
        CodecKind::UbfV2,
        false,
    )
    .unwrap();
    assert_eq!(hex_encode(&ping), "55455002001300000002072a");

    let flow = encode_envelope(
        &WireEnvelope {
            correlation_id: 3,
            msg: WireMessage::FlowCredit { credits: 64 },
        },
        CodecKind::UbfV2,
        false,
    )
    .unwrap();
    assert_eq!(hex_encode(&flow), "554550020012000000020340");

    let close = encode_envelope(
        &WireEnvelope {
            correlation_id: 9,
            msg: WireMessage::Close {
                reason: "bye".into(),
            },
        },
        CodecKind::UbfV2,
        false,
    )
    .unwrap();
    assert_eq!(hex_encode(&close), "554550020015000000050903627965");

    // Verify conformance/vectors.json exists on disk
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let json_text = fs::read_to_string(root.join("conformance").join("vectors.json")).unwrap();
    assert!(json_text.contains("55455002001300000002072a"));

    // Malformed vectors must all return ErrorCode::MalformedFrame
    for bad_hex in [
        "4d435002001300000002072a",
        "55455002001300",
        "55455002001300000002072a00",
        "5545500200137fffffff072a",
        "5545500200ee0000000101",
    ] {
        let err = decode_envelope(&hex_decode(bad_hex)).unwrap_err();
        assert_eq!(err.code, ErrorCode::MalformedFrame, "vector {}", bad_hex);
    }
}
