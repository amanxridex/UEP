use std::collections::BTreeSet;

use uep_core::budget::BudgetSpec;
use uep_core::codec::{
    decode_request_ubf, decode_response_ubf, encode_response_ubf, MAX_UBF_DEPTH,
};
use uep_core::error::ErrorCode;
use uep_core::parser::parse_program;
use uep_core::planner::Planner;
use uep_core::protocol::{ExecuteResponse, ExecutionMetrics, ExecutionStatus};
use uep_core::refs::{ReferenceManager, ReferencePolicy};
use uep_core::security::Principal;
use uep_core::transforms::eval_binary;
use uep_core::transforms::eval_unary;
use uep_core::ast::{BinOp, UnOp};
use uep_core::value::{RefHandle, TableData, UepType, Value};

#[test]
fn aud01_ubf_rejects_oom_length_and_trailing_bytes() {
    // Crafted UBF ExecuteResponse with TAG_TABLE and row_len = 0xFFFFFFFF
    let mut bad = Vec::new();
    bad.extend_from_slice(b"UEP\x01");
    bad.push(0x02); // MSG_EXEC_RESP
    let payload: Vec<u8> = vec![
        0, 0, 0, 1, b'r', // request_id
        0, 0, 0, 1, b'e', // execution_id
        1,                // status Completed
        1,                // has value = true
        0x08,             // TAG_TABLE
        0, 0, 0, 1,       // col_len = 1
        0, 0, 0, 1, b'c', // col name
        0xFF, 0xFF, 0xFF, 0xFF, // malicious row_len = 4 billion
    ];
    bad.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    bad.extend_from_slice(&payload);
    let err = decode_response_ubf(&bad).unwrap_err();
    assert_eq!(err.code, ErrorCode::MalformedFrame);

    // Trailing garbage bytes after valid frame must be rejected (AUD-12)
    let valid = encode_response_ubf(&ExecuteResponse {
        request_id: "r".into(),
        execution_id: "e".into(),
        status: ExecutionStatus::Completed,
        value: Some(Value::Int(7)),
        created_refs: vec![],
        error: None,
        metrics: ExecutionMetrics::default(),
    });
    let mut trailing = valid.clone();
    trailing.push(0x00);
    assert_eq!(
        decode_response_ubf(&trailing).unwrap_err().code,
        ErrorCode::MalformedFrame
    );

    // Crafted request with 0xFFFFFFFF input count
    let mut bad_req = Vec::new();
    bad_req.extend_from_slice(b"UEP\x01");
    bad_req.push(0x01);
    let rpay: Vec<u8> = vec![
        0, 0, 0, 1, b'r',
        0, 0, 0, 1, b's',
        0,
        0,
        0, 0, 0, 1, b'1',
        0xFF, 0xFF, 0xFF, 0xFF,
    ];
    bad_req.extend_from_slice(&(rpay.len() as u32).to_be_bytes());
    bad_req.extend_from_slice(&rpay);
    assert_eq!(
        decode_request_ubf(&bad_req).unwrap_err().code,
        ErrorCode::MalformedFrame
    );
}

#[test]
fn aud01_ubf_rejects_excessive_nesting_depth() {
    let mut v = Value::Int(1);
    for _ in 0..(MAX_UBF_DEPTH + 5) {
        v = Value::List(vec![v]);
    }
    let bytes = encode_response_ubf(&ExecuteResponse {
        request_id: "r".into(),
        execution_id: "e".into(),
        status: ExecutionStatus::Completed,
        value: Some(v),
        created_refs: vec![],
        error: None,
        metrics: ExecutionMetrics::default(),
    });
    assert_eq!(
        decode_response_ubf(&bytes).unwrap_err().code,
        ErrorCode::MalformedFrame
    );
}

#[test]
fn aud02_parser_rejects_excessive_nesting_depth() {
    let deep = format!("return {}1{}", "(".repeat(200), ")".repeat(200));
    let err = parse_program(&deep).unwrap_err();
    assert_eq!(err.code, ErrorCode::ParseError);

    let deep_unary = format!("return {}1", "-".repeat(200));
    let err2 = parse_program(&deep_unary).unwrap_err();
    assert_eq!(err2.code, ErrorCode::ParseError);
}

#[test]
fn aud03_checked_integer_arithmetic_prevents_panics() {
    assert!(eval_unary(UnOp::Neg, Value::Int(i64::MIN)).is_err());
    assert!(eval_binary(BinOp::Add, Value::Int(i64::MAX), Value::Int(1)).is_err());
    assert!(eval_binary(BinOp::Sub, Value::Int(i64::MIN), Value::Int(1)).is_err());
    assert!(eval_binary(BinOp::Mul, Value::Int(i64::MAX), Value::Int(2)).is_err());
    assert!(eval_binary(BinOp::Div, Value::Int(i64::MIN), Value::Int(-1)).is_err());
    assert!(eval_binary(BinOp::Mod, Value::Int(i64::MIN), Value::Int(-1)).is_err());
}

#[test]
fn aud04_table_data_rejects_ragged_rows_on_try_new() {
    let err = TableData::try_new(vec!["a".into(), "b".into()], vec![vec![Value::Int(1)]]).unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationError);
}

#[test]
fn aud05_planner_adds_waw_edge_on_variable_rebinding() {
    let prog = parse_program("x = 1\nx = 2\nreturn x").unwrap();
    let plan = Planner::build_plan(&prog.statements).unwrap();
    assert_eq!(plan.waves.len(), 2, "Sequential rebinding must not run in parallel wave");
    assert_eq!(plan.waves[0], vec![0]);
    assert_eq!(plan.waves[1], vec![1]);
}

#[test]
fn aud07_compound_ref_type_roundtrips_and_csprng_ids_unique() {
    let ty = UepType::List(Box::new(UepType::Ref(Box::new(UepType::Table))));
    assert_eq!(UepType::parse_full(&ty.to_string()), Some(ty.clone()));

    let resp = ExecuteResponse {
        request_id: "r".into(),
        execution_id: "e".into(),
        status: ExecutionStatus::Completed,
        value: Some(Value::Ref(RefHandle {
            id: "ref_0123456789abcdef0123456789abcdef".into(),
            inner_type: ty.clone(),
            row_count: 3,
            byte_size: 128,
            expires_in_ms: 5000,
        })),
        created_refs: vec![],
        error: None,
        metrics: ExecutionMetrics::default(),
    };
    let enc = encode_response_ubf(&resp);
    let dec = decode_response_ubf(&enc).unwrap();
    if let Some(Value::Ref(h)) = dec.value {
        assert_eq!(h.inner_type, ty);
    } else {
        panic!("Expected RefHandle");
    }

    let mgr = ReferenceManager::new(ReferencePolicy::default());
    let p = Principal::new("u", "t", ["ds:read"]).with_ceiling(BudgetSpec::default());
    let h1 = mgr.store(&p, "s1", Value::Int(1), BTreeSet::new(), None).unwrap();
    let h2 = mgr.store(&p, "s1", Value::Int(2), BTreeSet::new(), None).unwrap();
    assert_ne!(h1.id, h2.id);
    assert_eq!(h1.id.len(), 36);
}
