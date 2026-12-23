# OrchardCore Security Advisory (draft submitted privately)

**Title:** TUS upload ID path traversal allows arbitrary file deletion (Windows)
**Product:** OrchardCore — OrchardCore.Media.Tus feature
**Affected:** main since 0a12489 (2026-08-04, #14256); NOT present in v3.0.1 or earlier
**Severity:** High — CVSS 3.1: AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H = 7.1
**CWE:** CWE-22

## Summary
An authenticated user with ManageMedia can delete arbitrary files writable by the
application process by sending a traversal value (or an absolute path) as the TUS
upload ID on `DELETE /api/media/tus/{fileId}`.

## Details
`DiskTusTempStore.GetDataPath` combines the tenant temp directory with the raw
route value: `Path.Combine(_tempDirectory, fileId)`. tusdotnet's delete intent
validates only `FileExist` (`File.Exists` on the combined path) and
`FileHasNotExpired` (a missing cache entry is treated as not expired), so any
existing file reachable via `..` (or an absolute path) passes and is deleted.
No upload creation is required.

## PoC
1. Log in as a ManageMedia user.
2. Create a marker file outside the temp root.
3. `DELETE /api/media/tus/..\..\..\victim.txt` with `Tus-Resumable: 1.0.0`.
4. Observe `204` and the marker file deleted.

Tested on Windows, net11.0, SQLite, TUS enabled.
Matrix: raw backslash 204, `%5C` 204, absolute path 204, `%2F` 404,
unauthenticated 404, HEAD traversal returns 200 (file-existence oracle).

## Impact
Deletion of binaries, configuration, other tenants' App_Data, deployment
artefacts → DoS, tenant isolation loss, potential host takeover.

## Remediation
Reject `fileId` values containing separators or rooted paths, or enforce
containment after resolution (PathExtensions.IsOutsideOfBasePath, PR #20120).
Apply to the Azure Blob and S3 TUS temp stores as well.

## Credit
Parsa Mahmoudi. Reported privately; please keep private until a fix ships.
