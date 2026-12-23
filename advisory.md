# OrchardCore Security Advisory (draft)

Title: TUS upload ID path traversal allows arbitrary file deletion in OrchardCore
Product: OrchardCore (OrchardCore.Media.Tus)
Affected: main @ 382bc1cb208abec441fda9c948ac6a4ca7c65c83 (reproduced)
Severity: High (CVSS 3.1 AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H = 7.1)
CWE: CWE-22

## Summary
An authenticated user with ManageMedia can delete arbitrary files writable by the
app by sending a path traversal value as the TUS upload ID on DELETE.

## Details
DiskTusTempStore.GetDataPath combines the tenant temp directory with the raw route
value: Path.Combine(_tempDirectory, fileId). tusdotnet's delete intent validates
only FileExist (File.Exists on the combined path) and FileHasNotExpired (missing
cache key = not expired), so any existing file reachable via .. passes and is
deleted.

## PoC
1. Log in as a ManageMedia user.
2. Create a marker file outside the temp root.
3. Send: DELETE /api/media/tus/..\..\..\victim.txt with Tus-Resumable: 1.0.0
4. Observe 204 and the marker file deleted.

Confirmed on Windows with TUS enabled (default temp root
%LOCALAPPDATA%\OrchardCore\Temp\<Tenant>\TusUploads).

## Impact
Deletion of binaries, configuration, other tenants' App_Data or deployment
artefacts: persistent DoS, tenant isolation loss, possible takeover.

## Remediation
Validate the upload ID (reject separators/rooted paths) or enforce containment,
as done for deployment exports in PR #20120.

## Credit
Parsa Mahmoudi. Keep private until a fix is released.
