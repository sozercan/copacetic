---
title: Software lifecycle checks
---

Copa checks OS support by default only when patching without a scanner report. With a report, it makes no lifecycle requests unless you opt in.

- `--exit-on-eol` alone checks **only the OS**, even with a clean report. Confirmed EOL on any selected Linux platform blocks the image before patching, loading, pushing or exporting. `--ignore-errors` cannot override it, including in bulk and chart mode. Unknown support is a warning.
- `--lifecycle` opts into advisory runtime and package checks on the **input image**. `--lifecycle-output PATH` also opts in and writes a separate JSON report. Runtime and package findings never block patching, count as fixes or affect VEX.

```sh
# Check only the OS, using a mirror.
copa patch -i myapp:1 -r trivy.json --exit-on-eol --eol-api-url https://mirror.example.org/products

# Include inventory and save the assessment separately from VEX.
copa patch -i myapp:1 -r trivy.json -t patched \
  --lifecycle-output lifecycle.json -o fixes.json --format openvex
```

## Network access

Copa sends known product and release cycles, not package names, image names or local paths. The products base defaults to `https://endoflife.date/api/v1/products`. `--eol-api-url` changes only this provider. A mirror should support `PRODUCT/releases/CYCLE` under the base. Copa tries legacy OS routes first on mirrors and only tries a canonical alias on HTTP 404. Redirects must stay under the same origin and base path. Copa matches package URLs (PURLs) locally against `full` under that same base. If the mirror lacks `full`, package coverage is unknown; OS checks still work. There is no fallback to the public service.

## Coverage and limitations

Copa checks selected Linux platforms in registry, daemon and OCI layout inputs. Bulk and chart runs include only image jobs that reach patching. The BuildKit frontend is unchanged. Copa inspects the supplied filesystem, including previous patches, without executing target programs. Scanning may read additional layers even for an empty vulnerability report.

Release binaries and `make build` include Linux amd64 and arm64 inventory readers. Even from macOS, Copa sends the reader for the BuildKit worker's architecture, not the image's. It scans a read-only mount without network access or a helper image. Look for `Read lifecycle inventory from BuildKit worker` with `--debug`.

A plain `go build` does not bundle readers. A static Linux build can use its own executable. If no compatible reader is available or the worker cannot run it, Copa uses bounded gateway reads instead. This can be slower on images with many files.

Copa looks for OS release data, dpkg, RPM, APK and Chisel records, Go build information and modules, .NET shared and bundled runtimes and NuGet manifests, Python interpreters, virtual environments and distributions, and Node.js and npm installations. It searches hidden directories and files without execute permission. Framework references, orphaned Python package directories and `NODE_VERSION` alone are not proof of an installed runtime. Native AOT, stripped metadata and unidentified executables may leave gaps. An ordinary executable owned by a confirmed installed OS package does not by itself make the scan partial. Copa does not rewrite bundles or perform major upgrades based on these findings.

Trivy's optional `Results[].Packages` can add versioned PURLs from other ecosystems, including Maven. Copa checks the platform and image configuration digest before accepting the inventory. Unverified entries are skipped. Lifecycle findings never select updates, contribute to vulnerability counts or establish VEX remediation.

If the filesystem is unavailable, Copa uses report OS metadata only when it can verify the platform and configuration digest. Otherwise the OS check is inconclusive.

Platform checks run concurrently. After any required pull, each check has up to 10% of the patch timeout, capped at 30 seconds, including retries. For an empty report, Copa keeps the filesystem check within that budget and reserves time to check verified OS metadata when `--exit-on-eol` is set. The walk stops early to return the components found so far. A failed lifecycle check does not suppress a patch error or turn an otherwise successful empty report into a failure.

## Reading the report

`--lifecycle-output PATH` writes one `v1alpha1` JSON document with a `results` array, sorted by image and platform, even on a no-update or OS policy exit. Keep it separate from `-o` (VEX), the scan report or report directory, the bulk configuration, `--working-folder` and both OCI layouts. The file contains local paths and may disclose private inventory.

Each entry describes `state: input` and includes `image`, `platform`, an optional `digest`, `components`, `findings`, `gaps` and `errors`. Join findings and provider errors to components using `id` **within that entry**. `inspection` is `complete`, `partial` (discovery gaps) or `not-inspected` (filesystem unavailable). A complete inspection can have unknown support status. Provider errors include a source, ID and reason; they are separate from discovery gaps.

`eol` means the source confirms support ended for that scope. `supported` requires an explicit policy. `deprecated` is a publisher notice, not necessarily an end date. `unknown` means the provider cannot establish status. For OS packages and distribution-owned runtimes and libraries, upstream EOL is informational: a distribution may backport fixes. A separate bundled copy can still warrant a warning. The summary counts an installation once per status and platform, even when several providers agree.
