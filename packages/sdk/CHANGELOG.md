# Changelog — `@ueprotocol/sdk`

## 0.8.0-beta.1
- Initial experimental developer-preview npm package wrapping UEP `UEP\x02` (`v0.2` wire / `UBFv2` / `UCTF`) client.
- Added TLS transport option with fail-closed plaintext-over-non-loopback guard, `OperationContract` discovery helper, `executeAdaptive()`, and `cancel()` / `ExecutionPattern` helpers.
- Dual ESM (`.mjs`), CommonJS (`.cjs`), and TypeScript (`.d.ts`) outputs with zero external runtime dependencies.
