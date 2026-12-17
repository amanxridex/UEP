//! Minimal (<35 lines) UEP Native Rust Provider using public `uep-sdk` imports only.
use std::collections::BTreeMap;
use std::sync::Arc;
use uep_core::capability::Provider;
use uep_core::value::{TableData, UepType, Value};
use uep_sdk::{verify_provider_conformance, CapabilityBuilder, ProviderBuilder};

fn main() {
    let provider = Arc::new(
        ProviderBuilder::new("catalog", "1.0.0")
            .locality("local")
            .capability(
                CapabilityBuilder::read("catalog.lookup", "1.0.0", UepType::Table)
                    .scope("catalog:read")
                    .param_required("category", UepType::Text)
                    .handler(|ctx, args| {
                        ctx.check_cancelled()?;
                        let cat = args.get("category").and_then(Value::as_str).unwrap_or("");
                        let rows = vec![vec![Value::Text("ITEM-1".into()), Value::Text(cat.into()), Value::Int(12)]];
                        Ok(Value::Table(TableData::new(vec!["sku".into(), "cat".into(), "qty".into()], rows)))
                    }),
            )
            .expect("valid capability")
            .build(),
    );
    let report = verify_provider_conformance(&provider).expect("conformance ok");
    let val = provider
        .invoke("catalog.lookup", BTreeMap::from([("category".into(), Value::Text("optics".into()))]))
        .expect("invoke ok");
    println!("@rust-provider checks={} output={}", report.checks_passed, val.to_compact_text());
}
