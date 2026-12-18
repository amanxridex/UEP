# UEP Hardened Filesystem & Document Provider (`fs.*`)

**Path-confined filesystem and document intelligence provider with symlink/NTFS-junction protection, TOCTOU handle verification, chunked streaming, and CAS incremental patching.**

## Security Architecture
1. **Prefix Traversal & Link Check**: Rejects `..`, absolute paths, Windows prefixes, symlinks (`file_type().is_symlink()`), and Windows NTFS junctions/reparse points (`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`) on **every** path prefix component before `fs::canonicalize`.
2. **Post-Open TOCTOU Mitigation (`open_verified_read`)**: After opening `File`, re-checks `file.metadata()` (regular file, non-reparse, unchanged byte length) and re-verifies post-open canonical path matches inside the sandbox root.
3. **Budget Caps**: Full-file reads capped at `16 MiB` (`MAX_READ_FILE_BYTES`); larger files must stream via bounded `fs.read_chunk`.

## Capabilities
- Discovery & Metadata: `fs.list`, `fs.discover` (extension + depth bounds), `fs.stat` (size, mtime, SHA-384 fingerprint, line count), `fs.doc_ref` (compact persistent snapshot reference).
- Document Intelligence: `fs.index` (deterministic inverted keyword/line index), `fs.search`, `fs.extract` (Markdown headings & key-value sections).
- Streaming & Safe Mutation: `fs.read_chunk` (`offset`, `max_bytes`), `fs.write_text`, `fs.patch_incremental` (optimistic CAS guarded by `expected_sha384`), `fs.delete`.

## Verification
- Verified in `crates/uep-providers/tests/phase4d_providers_tests.rs` (`test_phase4d_hardened_fs_and_document_capabilities`) and `crates/uep-providers/tests/uep_integration_tests.rs`.
