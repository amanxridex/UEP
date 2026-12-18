# UEP Supabase-Compatible Provider (`supa.*`)

**Native HTTP PostgREST & Supabase Storage UEP provider enforcing user-scoped JWT Row-Level Security (RLS) and tenant isolation without Supabase MCP.**

## Security Guarantees
- **No `service_role` Exposure**: `SupabaseUserContext::new` explicitly rejects `role == "service_role"` or `service_role`-tagged JWTs with `PermissionDenied`.
- **User-Scoped RLS Headers**: Transmits caller-scoped `Authorization: Bearer <user_jwt>`, `apikey`, `X-UEP-User-Id`, and `X-UEP-Tenant-Id`.
- **Tenant Isolation**: `supa.select` automatically binds `tenant_id=eq.<user.tenant_id>`; `supa.insert` rejects cross-tenant `tenant_id` payloads before hitting the network.
- **Allowlists**: `allowed_tables` and `allowed_buckets` restrict accessible schema/storage surfaces.
- **No UEP Core Dependency**: UEP Core (`uep-core`) builds and operates with zero dependency on Supabase.

## Verification Scope & Honest Limitations
- **Verified**: `crates/uep-providers/tests/phase4d_providers_tests.rs` (`test_phase4d_supabase_provider_rls_and_tenant_isolation`) verifies user-scoped `supa.select`, `supa.insert`, `supa.storage_read`, `service_role` rejection, and cross-tenant spoof blocking against a local HTTP PostgREST/Storage contract server (`LocalHttpTestServer`).
- **Transport Note**: External HTTPS endpoints report `EXTERNAL_CLASSICAL_TLS_UNVERIFIED_PQ`; loopback contract tests use HTTP. Live hosted Supabase project integration was not run without project credentials.
