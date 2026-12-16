//! Property-based & deterministic fuzz-style robustness tests for lexer, parser,
//! UBFv1/UBFv2 decoders, and runtime budgets/types.

use uep_core::codec::{decode_request_ubf, decode_response_ubf};
use uep_core::parser::parse_program;
use uep_core::protocol::CodecKind;
use uep_core::value::{TableData, Value};
use uep_core::wire::{decode_envelope, encode_envelope, WireEnvelope, WireMessage};

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn fuzz_parser_never_panics_on_500_mutated_scripts() {
    let seeds = [
        "uep 0.1\nbudget tokens=100 ops=5\na = read memdb.query(table=\"users\")\nreturn a",
        "par { x = 1 + 2; y = 3 * 4 }\nif x == 3 { return y } else { return 0 }",
        "try { d = read ds.load(name=\"x\") ? [] } catch e { return e.code }",
        "j = join(a, b, on=(a.id == b.id), kind=\"left\") | group(by=[k]) | agg(c=count())",
    ];
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789_(){}[]:.,;=\"|?&!+-*/%<> \n#";
    let mut rng = XorShift64(0xdeadbeefcafebabe);

    for i in 0..500 {
        let base = seeds[i % seeds.len()].as_bytes().to_vec();
        let mut mutated = base.clone();
        let edits = (rng.next() % 8) + 1;
        for _ in 0..edits {
            if mutated.is_empty() {
                break;
            }
            let pos = (rng.next() as usize) % mutated.len();
            match rng.next() % 3 {
                0 => mutated[pos] = alphabet[(rng.next() as usize) % alphabet.len()],
                1 => mutated.insert(pos, alphabet[(rng.next() as usize) % alphabet.len()]),
                _ => {
                    mutated.remove(pos);
                }
            }
        }
        if let Ok(s) = String::from_utf8(mutated) {
            let _ = parse_program(&s); // Must return Ok or Err, NEVER panic
        }
    }
}

#[test]
fn fuzz_wire_decoders_never_panic_on_500_corrupted_frames() {
    let valid_tbl = TableData::new(
        vec!["id".into(), "name".into(), "flag".into()],
        vec![
            vec![Value::Int(1), Value::Text("a".into()), Value::Bool(true)],
            vec![Value::Int(-5), Value::Null, Value::Bool(false)],
        ],
    );
    let valid_v2 = encode_envelope(
        &WireEnvelope {
            correlation_id: 1,
            msg: WireMessage::ProviderInvokeResult {
                ok: true,
                value: Some(Value::Table(valid_tbl)),
                error: None,
            },
        },
        CodecKind::UbfV2,
        true,
    )
    .unwrap();

    let mut rng = XorShift64(0x123456789abcdef0);
    for i in 0..500 {
        let mut buf = if i % 2 == 0 {
            valid_v2.clone()
        } else {
            let len = (rng.next() as usize % 64) + 1;
            (0..len).map(|_| (rng.next() & 0xFF) as u8).collect()
        };
        if !buf.is_empty() {
            let flips = (rng.next() % 5) + 1;
            for _ in 0..flips {
                let p = (rng.next() as usize) % buf.len();
                buf[p] ^= ((rng.next() & 0xFF) as u8).max(1);
            }
        }
        let _ = decode_envelope(&buf);
        let _ = decode_request_ubf(&buf);
        let _ = decode_response_ubf(&buf);
    }
}
