# OrchardCore — TUS upload ID path traversal (arbitrary file deletion)

Authorized security research by **Parsa Mahmoudi**.

| | |
|---|---|
| Product | OrchardCore (OrchardCore.Media.Tus) |
| Class | CWE-22 path traversal -> CWE-73 arbitrary file delete |
| Severity | High — CVSS 3.1 7.1 |
| Tested | main @ 382bc1cb208abec441fda9c948ac6a4ca7c65c83 (Windows, net11.0, SQLite) |
| Auth | authenticated user with MediaPermissions.ManageMedia |
| Status | **reported privately, coordinated disclosure** |

## Summary

The TUS endpoint is mapped as `/api/media/tus/{fileId?}`. On `DELETE`, tusdotnet
only requires the upload to "exist" and not be expired; the storage layer then
deletes `Path.Combine(tempRoot, fileId)` where `fileId` is the raw route value.
A caller can delete any file the application process can write by sending a
traversal value (on Windows a plain backslash suffices).

## Root cause

`src/OrchardCore.Modules/OrchardCore.Media/Services/DiskTusTempStore.cs`

```csharp
private string GetDataPath(string fileId) =>
    Path.Combine(_tempDirectory, fileId);
```

`DeleteFileHandler` requires only `FileExist` + `FileHasNotExpired`:
`File.Exists` on the combined path is true for any existing target, and a missing
expiration cache entry is treated as "not expired". Then
`DeleteFileAsync(fileId)` -> `TryDelete` -> `File.Delete`.

Default temp root: `%LOCALAPPDATA%\OrchardCore\Temp\<Tenant>\TusUploads`
(or `OrchardCore:TempDirectory:Path` when configured).

## Reproduction

```http
DELETE /api/media/tus/..\..\..\victim.txt HTTP/1.1
Host: 127.0.0.1:5099
Tus-Resumable: 1.0.0
Cookie: <session of a ManageMedia user>
```

Result: **HTTP 204** and the victim file outside the temp directory was deleted.
Evidence: `evidence/transcript.txt`, `evidence/proof.txt`.
PoC: `poc/poc_f001.py` (local lab only).

## Impact

An authenticated media manager can delete arbitrary files writable by the app:
binaries, `web.config`/`appsettings.json`, other tenants' `App_Data`, deployment
artefacts -> denial of service, tenant-isolation loss, potential host takeover.

## Remediation

Reject `fileId` values containing path separators or rooted paths, and/or enforce
containment after resolution (the `PathExtensions.IsOutsideOfBasePath` pattern
introduced by PR #20120). Apply the same to the Azure Blob and S3 TUS temp stores.
Until a fix is available: disable `OrchardCore.Media.Tus` or restrict
ManageMedia to trusted administrators only.

## Disclosure

Reported privately via GitHub Security Advisories (draft in `advisory.md`).
The full technical details are published here **after** a fixed release ships.
