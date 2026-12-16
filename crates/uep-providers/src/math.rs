//! Deterministic mathematical and statistical aggregation provider.

use std::collections::BTreeMap;

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::value::{UepType, Value};

pub struct MathProvider;

impl MathProvider {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MathProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl Provider for MathProvider {
    fn namespace(&self) -> &str {
        "math"
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![
            CapabilitySpec {
                id: "math.stats".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Read,
                required_scope: "math:read".to_string(),
                params: vec![ParamSpec::required(
                    "values",
                    UepType::List(Box::new(UepType::Float)),
                )],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Compute count, sum, mean, min, max, variance, and stddev.".to_string(),
            },
            CapabilitySpec {
                id: "math.sum".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Read,
                required_scope: "math:read".to_string(),
                params: vec![ParamSpec::required(
                    "values",
                    UepType::List(Box::new(UepType::Float)),
                )],
                return_type: UepType::Float,
                idempotent: true,
                summary: "Sum a list of numbers.".to_string(),
            },
            CapabilitySpec {
                id: "math.dot".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Read,
                required_scope: "math:read".to_string(),
                params: vec![
                    ParamSpec::required("a", UepType::List(Box::new(UepType::Float))),
                    ParamSpec::required("b", UepType::List(Box::new(UepType::Float))),
                ],
                return_type: UepType::Float,
                idempotent: true,
                summary: "Compute dot product of two equal-length numeric vectors.".to_string(),
            },
            CapabilitySpec {
                id: "math.eval".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Read,
                required_scope: "math:read".to_string(),
                params: vec![
                    ParamSpec::required("op", UepType::Text),
                    ParamSpec::required("a", UepType::Float),
                    ParamSpec::required("b", UepType::Float),
                ],
                return_type: UepType::Float,
                idempotent: true,
                summary: "Evaluate deterministic binary operation (add, sub, mul, div, pow).".to_string(),
            },
        ]
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        match cap_id {
            "math.stats" => {
                let nums = extract_floats(args.get("values"), "values")?;
                if nums.is_empty() {
                    return Err(UepError::new(
                        ErrorCode::ProviderError,
                        "math.stats requires at least one numeric value",
                    ));
                }
                let n = nums.len() as f64;
                let sum: f64 = nums.iter().sum();
                let mean = sum / n;
                let min = nums.iter().cloned().fold(f64::INFINITY, f64::min);
                let max = nums.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
                let variance = nums.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
                let stddev = variance.sqrt();

                let mut rec = BTreeMap::new();
                rec.insert("count".into(), Value::Int(nums.len() as i64));
                rec.insert("sum".into(), Value::Float(sum));
                rec.insert("mean".into(), Value::Float(mean));
                rec.insert("min".into(), Value::Float(min));
                rec.insert("max".into(), Value::Float(max));
                rec.insert("variance".into(), Value::Float(variance));
                rec.insert("stddev".into(), Value::Float(stddev));
                Ok(Value::Record(rec))
            }
            "math.sum" => {
                let nums = extract_floats(args.get("values"), "values")?;
                Ok(Value::Float(nums.iter().sum()))
            }
            "math.dot" => {
                let a = extract_floats(args.get("a"), "a")?;
                let b = extract_floats(args.get("b"), "b")?;
                if a.len() != b.len() {
                    return Err(UepError::new(
                        ErrorCode::ProviderError,
                        format!("Vector length mismatch in math.dot: {} vs {}", a.len(), b.len()),
                    ));
                }
                let dot: f64 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
                Ok(Value::Float(dot))
            }
            "math.eval" => {
                let op = args
                    .get("op")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'op' must be Text"))?;
                let a = args
                    .get("a")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'a' must be numeric"))?;
                let b = args
                    .get("b")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'b' must be numeric"))?;
                let res = match op {
                    "add" => a + b,
                    "sub" => a - b,
                    "mul" => a * b,
                    "div" => {
                        if b == 0.0 {
                            return Err(UepError::new(ErrorCode::ProviderError, "Division by zero"));
                        }
                        a / b
                    }
                    "pow" => a.powf(b),
                    other => {
                        return Err(UepError::new(
                            ErrorCode::ValidationError,
                            format!("Unsupported math.eval op '{}'", other),
                        ))
                    }
                };
                Ok(Value::Float(res))
            }
            other => Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown math capability '{}'", other),
            )),
        }
    }
}

fn extract_floats(val: Option<&Value>, label: &str) -> UepResult<Vec<f64>> {
    match val {
        Some(Value::List(items)) => items
            .iter()
            .map(|v| {
                v.as_f64().ok_or_else(|| {
                    UepError::new(
                        ErrorCode::TypeError,
                        format!("All elements of '{}' must be numeric", label),
                    )
                })
            })
            .collect(),
        _ => Err(UepError::new(
            ErrorCode::TypeError,
            format!("'{}' must be List<Float>", label),
        )),
    }
}
