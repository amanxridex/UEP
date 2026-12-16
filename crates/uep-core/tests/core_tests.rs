use std::collections::HashMap;

use uep_core::codec::{decode_request_ubf, encode_request_ubf, encode_request_uctf};
use uep_core::error::ErrorCode;
use uep_core::lexer::tokenize;
use uep_core::parser::parse_program;
use uep_core::planner::Planner;
use uep_core::protocol::ExecuteRequest;
use uep_core::value::{approx_token_count, UepType};

#[test]
fn test_lexer_and_parser_roundtrip() {
    let src = r#"
uep 0.1
budget tokens=250 ops=8 ms=500 rows=50
in region: Text = "EU"
# comment
a = read memdb.query(table="users") | filter(country == "India" && spend >= 100.0)
b = a | select(id, country) | sort(id desc) | limit(5)
return b
"#;
    let toks = tokenize(src).expect("tokenize failed");
    assert!(!toks.is_empty());

    let prog = parse_program(src).expect("parse failed");
    assert_eq!(prog.version, Some(0.1));
    assert_eq!(prog.inputs.len(), 1);
    assert_eq!(prog.inputs[0].ty, UepType::Text);
    assert_eq!(prog.statements.len(), 2);
    assert!(prog.return_stmt.is_some());
}

#[test]
fn test_parser_rejects_bad_syntax_with_span() {
    let err = parse_program("budget\nreturn 1").unwrap_err();
    assert_eq!(err.code, ErrorCode::ParseError);
    assert!(err.span.is_some());
}

#[test]
fn test_planner_builds_parallel_waves_for_independent_bindings() {
    let src = r#"
a = 1 + 2
b = 3 + 4
c = a + b
return c
"#;
    let prog = parse_program(src).unwrap();
    let plan = Planner::build_plan(&prog.statements).unwrap();
    assert_eq!(plan.waves.len(), 2);
    assert_eq!(plan.waves[0].len(), 2);
    assert_eq!(plan.waves[1].len(), 1);
    assert_eq!(plan.max_parallelism, 2);
}

#[test]
fn test_uctf_and_ubf_request_encoding() {
    let mut req = ExecuteRequest::new("sess_9", "return 42");
    req.idempotency_key = Some("k1".into());
    let uctf = encode_request_uctf(&req);
    assert!(uctf.contains("@uep 0.1 req=req_1 sess=sess_9 idem=k1"));

    let ubf = encode_request_ubf(&req);
    let dec = decode_request_ubf(&ubf).unwrap();
    assert_eq!(dec.session_id, "sess_9");
    assert_eq!(dec.idempotency_key.as_deref(), Some("k1"));
    assert_eq!(dec.script, "return 42");
}

#[test]
fn test_approx_token_count_non_zero() {
    assert_eq!(approx_token_count(""), 0);
    assert!(approx_token_count("read memdb.query(table=\"users\")") > 4);
    let _ = HashMap::<String, String>::new();
}
