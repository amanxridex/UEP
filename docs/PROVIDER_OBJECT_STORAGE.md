# UEP Native Object Storage Provider (`obj.*`)

**Generic S3-compatible REST HTTP object storage provider with bucket/prefix tenant scoping, HTTP `Range` streaming reads, ETag/SHA-384 fingerprints, and version references.**

## Capabilities
- `obj.list`: Discover bucket objects via `GET /{bucket}?list-type=2&prefix=...`.
- `obj.head`: Fetch object size, ETag, `x-amz-version-id`, and SHA-384 metadata via `HEAD`.
- `obj.get_range`: Bounded streaming byte-range read (`Range: bytes=start-end` -> `206 Partial Content`).
- `obj.ref_descriptor`: Compact versioned URI descriptor (`s3://{bucket}/{key}@{version}#{etag}`) keeping binary blobs out of AI context.
- `obj.put`, `obj.delete`: Scoped uploads and deletions (`PermissionDenied` if `readonly = true`, unpermitted bucket, or outside `required_prefix`).

## Verification Scope
- **Verified**: `test_phase4d_object_storage_and_google_drive_contracts` exercises `obj.put`, `obj.get_range` (`206`), prefix policy rejection, and bucket isolation against a local S3-compatible HTTP server (`LocalHttpTestServer`).
- **Unverified on Host**: Live AWS S3 / MinIO daemon execution (neither `minio` nor `docker` is present on this host).
