# UEP Native Google Drive v3 Provider (`gdrive.*`)

**Native Google Drive REST v3 provider using scoped OAuth 2.0 bearer authorisation without MCP or third-party AI SDK wrappers.**

## Capabilities
- `gdrive.transport_posture`: Reports account email, active OAuth scopes, `simulated_endpoint` status, and transport security posture.
- `gdrive.list_files`: Folder traversal (`'{folder_id}' in parents`), query filtering, and cursor pagination (`pageToken` / `nextPageToken`).
- `gdrive.metadata`, `gdrive.read_content`, `gdrive.ref`: File metadata, `/drive/v3/files/{id}?alt=media` retrieval, and compact SHA-384 persistent reference generation.
- `gdrive.start_changes_token`, `gdrive.changes`: Incremental `/drive/v3/changes` delta cursor workflow.

## Security & Verification Honesty
- Enforces OAuth scope checks (`drive.readonly` / `drive.file` / `drive`) prior to dispatch.
- Never stores or emits raw OAuth access tokens into model-facing records.
- **Simulated vs Live Verification**: Because no Google Workspace OAuth credentials are configured on this host, `gdrive.*` has been verified solely against an isolated local HTTP Drive v3 contract simulator (`simulated_endpoint = true`), **NOT** against a live user Google Drive account. Live Google API calls over external classical TLS report `EXTERNAL_CLASSICAL_TLS_UNVERIFIED_PQ` (not end-to-end post-quantum).
