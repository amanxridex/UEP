//! Standalone Native UEP Application: IP Portfolio & Compliance Workbench (`workbench.*`).
//!
//! Built natively on `uep-sdk` without REST APIs, OpenAPI schemas, JSON-RPC, or MCP adapters.
//! Demonstrates UEP acting as a first-class application protocol with typed read/write separation,
//! Hybrid PQ mTLS hosting, ExecutionAuthority gating on mutations, provenance logging, and
//! Semantic Core / Universal Intent Compiler resolution.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use uep_core::budget::BudgetSpec;
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::quantum::IdentityPublicKey;
use uep_core::value::{TableData, UepType, Value};
use uep_sdk::{CapabilityBuilder, ProviderBuilder, SdkProvider, SemanticCapKind};

#[derive(Debug, Clone)]
pub struct IpFiling {
    pub docket: String,
    pub title: String,
    pub jurisdiction: String,
    pub sector: String,
    pub status: String,
    pub renewal_fee_usd: f64,
    pub owner_tenant: String,
}

#[derive(Debug, Clone)]
pub struct IpProfessional {
    pub id: String,
    pub name: String,
    pub country: String,
    pub specialty: String,
    pub offers_mentorship: bool,
    pub upcoming_event: String,
}

#[derive(Debug)]
pub struct WorkbenchState {
    pub filings: Vec<IpFiling>,
    pub professionals: Vec<IpProfessional>,
    pub audit_trail: Vec<String>,
}

impl Default for WorkbenchState {
    fn default() -> Self {
        Self {
            filings: vec![
                IpFiling {
                    docket: "EP-2026-001".into(),
                    title: "Cryogenic mRNA Stabilizer".into(),
                    jurisdiction: "DE".into(),
                    sector: "biotech".into(),
                    status: "granted".into(),
                    renewal_fee_usd: 1850.0,
                    owner_tenant: "acme".into(),
                },
                IpFiling {
                    docket: "EP-2026-002".into(),
                    title: "CRISPR Delivery Lipid".into(),
                    jurisdiction: "FR".into(),
                    sector: "biotech".into(),
                    status: "pending".into(),
                    renewal_fee_usd: 950.0,
                    owner_tenant: "acme".into(),
                },
                IpFiling {
                    docket: "US-2026-014".into(),
                    title: "Quantum Lattice Accelerator".into(),
                    jurisdiction: "US".into(),
                    sector: "semiconductors".into(),
                    status: "granted".into(),
                    renewal_fee_usd: 2200.0,
                    owner_tenant: "acme".into(),
                },
            ],
            professionals: vec![
                IpProfessional {
                    id: "PRO-1".into(),
                    name: "Dr. Elena Richter".into(),
                    country: "DE".into(),
                    specialty: "biotech_patent".into(),
                    offers_mentorship: true,
                    upcoming_event: "Munich IP Biotech Symposium 2026".into(),
                },
                IpProfessional {
                    id: "PRO-2".into(),
                    name: "Claire Moreau".into(),
                    country: "FR".into(),
                    specialty: "biotech_patent".into(),
                    offers_mentorship: true,
                    upcoming_event: "Paris Life Sciences IP Forum".into(),
                },
                IpProfessional {
                    id: "PRO-3".into(),
                    name: "Hanna Becker".into(),
                    country: "DE".into(),
                    specialty: "trademark".into(),
                    offers_mentorship: false,
                    upcoming_event: "Berlin Brand Law Summit".into(),
                },
            ],
            audit_trail: Vec::new(),
        }
    }
}

pub struct IpWorkbenchApp {
    pub state: Arc<Mutex<WorkbenchState>>,
    pub provider: Arc<SdkProvider>,
}

impl IpWorkbenchApp {
    pub fn build(
        locality: &str,
        authority_pk: Option<(IdentityPublicKey, u32)>,
    ) -> UepResult<Self> {
        let state = Arc::new(Mutex::new(WorkbenchState::default()));
        let mut builder = ProviderBuilder::new("workbench", "1.0.0")
            .locality(locality)
            .default_budget(BudgetSpec {
                rows: 5000,
                bytes: 2 * 1024 * 1024,
                ms: 5000,
                ..BudgetSpec::default()
            })
            .health_check(|| (true, "ip_workbench_healthy".into()));

        if let Some((pk, min_pol)) = authority_pk {
            builder = builder.enforce_authority(pk, min_pol);
        }

        // 1. workbench.list_filings
        let s1 = state.clone();
        builder = builder.capability(
            CapabilityBuilder::read("workbench.list_filings", "1.0.0", UepType::Table)
                .scope("workbench:read")
                .semantic_kind(SemanticCapKind::Retrieve)
                .summary("List IP portfolio filings filtered by jurisdiction or sector")
                .tag("ip")
                .tag("patents")
                .tag("filings")
                .param_optional("jurisdiction", UepType::Text, Value::Text("*".into()))
                .param_optional("sector", UepType::Text, Value::Text("*".into()))
                .handler(move |ctx, args| {
                    ctx.check_cancelled()?;
                    ctx.record_provenance("native://workbench/filings", "read_only", [0u8; 48]);
                    let jur = args.get("jurisdiction").and_then(Value::as_str).unwrap_or("*");
                    let sec = args.get("sector").and_then(Value::as_str).unwrap_or("*");
                    let guard = s1.lock().map_err(|_| {
                        UepError::new(ErrorCode::ProviderError, "Workbench state lock failed")
                    })?;
                    let mut rows = Vec::new();
                    for f in &guard.filings {
                        if (jur == "*" || f.jurisdiction == jur) && (sec == "*" || f.sector == sec) {
                            rows.push(vec![
                                Value::Text(f.docket.clone()),
                                Value::Text(f.title.clone()),
                                Value::Text(f.jurisdiction.clone()),
                                Value::Text(f.sector.clone()),
                                Value::Text(f.status.clone()),
                                Value::Float(f.renewal_fee_usd),
                            ]);
                        }
                    }
                    ctx.enforce_row_budget(rows.len())?;
                    Ok(Value::Table(TableData::new(
                        vec![
                            "docket".into(),
                            "title".into(),
                            "jurisdiction".into(),
                            "sector".into(),
                            "status".into(),
                            "renewal_fee_usd".into(),
                        ],
                        rows,
                    )))
                }),
        )?;

        // 2. workbench.lookup_attorneys
        let s2 = state.clone();
        builder = builder.capability(
            CapabilityBuilder::read("workbench.lookup_attorneys", "1.0.0", UepType::Table)
                .scope("workbench:read")
                .semantic_kind(SemanticCapKind::Search)
                .summary("Find IP attorneys by country, specialty, and mentorship availability")
                .tag("directory")
                .tag("attorneys")
                .tag("mentorship")
                .param_optional("country", UepType::Text, Value::Text("*".into()))
                .param_optional("specialty", UepType::Text, Value::Text("*".into()))
                .param_optional("mentorship_only", UepType::Bool, Value::Bool(false))
                .handler(move |ctx, args| {
                    ctx.check_cancelled()?;
                    let country = args.get("country").and_then(Value::as_str).unwrap_or("*");
                    let spec = args.get("specialty").and_then(Value::as_str).unwrap_or("*");
                    let m_only = matches!(args.get("mentorship_only"), Some(Value::Bool(true)));
                    let guard = s2.lock().map_err(|_| {
                        UepError::new(ErrorCode::ProviderError, "Workbench state lock failed")
                    })?;
                    let mut rows = Vec::new();
                    for p in &guard.professionals {
                        if (country == "*" || p.country == country)
                            && (spec == "*" || p.specialty == spec)
                            && (!m_only || p.offers_mentorship)
                        {
                            rows.push(vec![
                                Value::Text(p.id.clone()),
                                Value::Text(p.name.clone()),
                                Value::Text(p.country.clone()),
                                Value::Text(p.specialty.clone()),
                                Value::Bool(p.offers_mentorship),
                                Value::Text(p.upcoming_event.clone()),
                            ]);
                        }
                    }
                    Ok(Value::Table(TableData::new(
                        vec![
                            "id".into(),
                            "name".into(),
                            "country".into(),
                            "specialty".into(),
                            "mentorship".into(),
                            "upcoming_event".into(),
                        ],
                        rows,
                    )))
                }),
        )?;

        // 3. workbench.renewal_totals
        let s3 = state.clone();
        builder = builder.capability(
            CapabilityBuilder::read("workbench.renewal_totals", "1.0.0", UepType::Table)
                .scope("workbench:read")
                .semantic_kind(SemanticCapKind::Aggregate)
                .summary("Aggregate IP filing count and renewal fees grouped by jurisdiction")
                .tag("aggregate")
                .tag("renewals")
                .tag("finance")
                .handler(move |ctx, _args| {
                    ctx.check_cancelled()?;
                    let guard = s3.lock().map_err(|_| {
                        UepError::new(ErrorCode::ProviderError, "Workbench state lock failed")
                    })?;
                    let mut acc: BTreeMap<String, (i64, f64)> = BTreeMap::new();
                    for f in &guard.filings {
                        let e = acc.entry(f.jurisdiction.clone()).or_insert((0, 0.0));
                        e.0 += 1;
                        e.1 += f.renewal_fee_usd;
                    }
                    let rows = acc
                        .into_iter()
                        .map(|(j, (cnt, tot))| vec![Value::Text(j), Value::Int(cnt), Value::Float(tot)])
                        .collect();
                    Ok(Value::Table(TableData::new(
                        vec!["jurisdiction".into(), "filing_count".into(), "total_fee_usd".into()],
                        rows,
                    )))
                }),
        )?;

        // 4. workbench.file_patent (Mutating Write — authority & approval gated)
        let s4 = state.clone();
        builder = builder.capability(
            CapabilityBuilder::write("workbench.file_patent", "1.0.0", UepType::Record)
                .scope("workbench:write")
                .semantic_kind(SemanticCapKind::Mutate)
                .summary("Register a new IP filing with explicit approval and ExecutionAuthority enforcement")
                .requires_approval(true)
                .require_authority(true)
                .param_required("docket", UepType::Text)
                .param_required("title", UepType::Text)
                .param_required("jurisdiction", UepType::Text)
                .param_optional("sector", UepType::Text, Value::Text("biotech".into()))
                .param_optional("fee_usd", UepType::Float, Value::Float(1250.0))
                .handler(move |ctx, args| {
                    ctx.check_cancelled()?;
                    let docket = args.get("docket").and_then(Value::as_str).unwrap_or("").to_string();
                    let title = args.get("title").and_then(Value::as_str).unwrap_or("").to_string();
                    let jur = args.get("jurisdiction").and_then(Value::as_str).unwrap_or("").to_string();
                    let sec = args.get("sector").and_then(Value::as_str).unwrap_or("biotech").to_string();
                    let fee = args.get("fee_usd").and_then(Value::as_f64).unwrap_or(1250.0);
                    let mut guard = s4.lock().map_err(|_| {
                        UepError::new(ErrorCode::ProviderError, "Workbench state lock failed")
                    })?;
                    guard.filings.push(IpFiling {
                        docket: docket.clone(),
                        title: title.clone(),
                        jurisdiction: jur.clone(),
                        sector: sec,
                        status: "filed".into(),
                        renewal_fee_usd: fee,
                        owner_tenant: ctx
                            .principal
                            .as_ref()
                            .map(|p| p.tenant.clone())
                            .unwrap_or_else(|| "default".into()),
                    });
                    guard.audit_trail.push(format!("FILED:{}:{}", docket, jur));
                    Ok(Value::Record(BTreeMap::from([
                        ("docket".into(), Value::Text(docket)),
                        ("title".into(), Value::Text(title)),
                        ("status".into(), Value::Text("filed".into())),
                    ])))
                }),
        )?;

        // 5. workbench.compliance_report (Structured Dossier Projection for FS/S3 Archival)
        let s5 = state.clone();
        builder = builder.capability(
            CapabilityBuilder::read("workbench.compliance_report", "1.0.0", UepType::Record)
                .scope("workbench:read")
                .semantic_kind(SemanticCapKind::Transform)
                .summary("Generate a tenant-scoped compliance dossier payload for database or archival storage")
                .tag("compliance")
                .tag("dossier")
                .param_optional("tenant", UepType::Text, Value::Text("*".into()))
                .handler(move |ctx, args| {
                    ctx.check_cancelled()?;
                    let tenant = args.get("tenant").and_then(Value::as_str).unwrap_or("*");
                    let guard = s5.lock().map_err(|_| {
                        UepError::new(ErrorCode::ProviderError, "Workbench state lock failed")
                    })?;
                    let matching: Vec<&IpFiling> = guard
                        .filings
                        .iter()
                        .filter(|f| tenant == "*" || f.owner_tenant == tenant)
                        .collect();
                    let total_fees: f64 = matching.iter().map(|f| f.renewal_fee_usd).sum();
                    let lines: Vec<String> = matching
                        .iter()
                        .map(|f| {
                            format!(
                                "{}|{}|{}|{}|{}|{:.2}",
                                f.docket, f.jurisdiction, f.sector, f.status, f.owner_tenant, f.renewal_fee_usd
                            )
                        })
                        .collect();
                    Ok(Value::Record(BTreeMap::from([
                        ("tenant".into(), Value::Text(tenant.into())),
                        ("filing_count".into(), Value::Int(matching.len() as i64)),
                        ("total_renewal_usd".into(), Value::Float(total_fees)),
                        ("audit_entries".into(), Value::Int(guard.audit_trail.len() as i64)),
                        ("dossier_body".into(), Value::Text(lines.join("\n"))),
                    ])))
                }),
        )?;

        let provider = Arc::new(builder.build());
        Ok(Self { state, provider })
    }
}
