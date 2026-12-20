---
title: Multi-Platform Patching
---

This guide covers Copa's multi-platform patching capabilities for securing applications across diverse hardware platforms.

## Overview

[Multi-platform images](https://docs.docker.com/build/building/multi-platform/) contain multiple platform-specific variants of the same application. Copa can automatically detect and patch these images across all supported platforms or target specific architectures based on your needs.

### Supported Architectures

Copa supports patching the following platforms:

| Platform        | Description                              |
| --------------- | ---------------------------------------- |
| `linux/amd64`   | 64-bit x86 (Intel/AMD)                   |
| `linux/arm64`   | 64-bit ARM (Apple Silicon, AWS Graviton) |
| `linux/arm/v7`  | 32-bit ARM v7                            |
| `linux/arm/v6`  | 32-bit ARM v6                            |
| `linux/386`     | 32-bit x86                               |
| `linux/ppc64le` | PowerPC 64-bit Little Endian             |
| `linux/s390x`   | IBM System z                             |
| `linux/riscv64` | 64-bit RISC-V                            |

Native Chisel re-cuts have one narrower exception: `linux/arm/v6` is not
supported for images that use `/var/lib/chisel/manifest.wall`. See
[Ubuntu Chiseled Images](./chiseled-images.md#platforms-and-provenance).

:::note
When Copa discovers multiple platforms and you don't specify a report or `--platform`, it patches supported platforms and preserves the others, including each Windows version, even with `--ignore-errors`. If none of those platforms are supported, Copa stops before publishing. To service a single eligible Windows manifest separately, use [experimental Windows reconstruction](#windows-reconstruction-experimental).
:::

## Windows reconstruction (experimental)

Windows containers [receive OS updates through new base images](https://learn.microsoft.com/virtualization/windowscontainers/deploy-containers/update-containers). From a Linux BuildKit worker, Copa can reconstruct a **single** `windows/amd64` application on Nano Server or Server Core without its Dockerfile or a Windows `RUN` step.

Both image families support LTSC 2022 (`10.0.20348.x`) and LTSC 2025 (`10.0.26100.x`). Copa identifies the family by matching the installed parent layers against Microsoft's published images. It keeps the same family and LTSC release and updates only the revision. For example, an application on Server Core LTSC 2022 stays on Server Core LTSC 2022.

```bash
COPA_EXPERIMENTAL=1 copa patch \
  -i mcr.microsoft.com/dotnet/samples:aspnetapp-10.0-nanoserver-ltsc2022 \
  -t registry.example.com/team/aspnetapp:serviced --push
```

With `COPA_EXPERIMENTAL=1`, `copa patch` detects Windows from the registry image configuration. No `--platform` or Windows-specific flag is required. Replace the destination with a repository you can read and push to. Use `--addr` to select a Linux BuildKit worker if needed. Both Copa and the worker need registry access. For an index, pass the specific Windows child manifest by digest, not the index tag. This mode writes a separate image and refuses to replace a destination index.

Copa verifies the installed Microsoft parent and inspects every application layer. It supports two copy-only layouts:

- **Private application directory:** `WORKDIR` names one top-level directory, such as `C:\app` or `C:\service`, containing all application files. This works for native applications and for .NET or ASP.NET Core 10.0.x images. Directory names may contain ASCII letters, digits, underscores, hyphens and interior dots.
- **Drive-root executable:** a native image with an empty or root `WORKDIR` starts a single `.exe` directly. Copa copies only that executable and a matching `.conf` file if the arguments name it and the image contains it. A configuration file supplied at deployment stays external. For example, `C:\nats-server.exe` with `--config nats-server.conf` keeps both files at their original paths. Copa never copies the whole drive.

Application paths must not overlap entries in either the original parent or the serviced base. Reconstruction stops if the historical parent cannot be verified. The inspector accepts up to 65,536 payload paths, at most 260 bytes per tar path, and up to 512 MiB per uncompressed layer, including the combined application and runtime output layer.

- **OS only:** Copa pins the matching `mcr.microsoft.com/windows/nanoserver` or `mcr.microsoft.com/windows/servercore` image by digest and verifies every base layer. If the revision is already current, no image is pushed. For .NET, a Linux amd64 tool checks the official win-x64 runtime ZIP against Microsoft's SHA-512 release metadata before extraction. Copa keeps the installed runtime version and sets `PATH` and `DOTNET_ROOT` in the image environment instead of replaying registry changes.
- **Unsupported:** LTSC 2019, full Windows and Windows Server images, IIS or other feature installations, custom registry or system-file changes, non-default application ACLs, links, overlapping files, deletions, volumes, and custom .NET paths. This mode requires `--push` and does not accept a scanner report, VEX output, source policy, local loader, OCI layout, or bulk configuration.

Server Core images are several gigabytes. On a cold worker, allow room for both the source and replacement layers and consider `--timeout 20m`.

Copa uploads by digest, then checks the base, application settings, and file contents before assigning the destination tag. A failed check can leave an untagged manifest in the destination repository. **Test startup, permissions, and application health on Windows and rescan before deployment.** Image reconstruction does not verify runtime compatibility or certify that specific CVEs were fixed.

### Windows HostProcess images

[HostProcess containers](https://kubernetes.io/docs/tasks/configure-pod-container/create-hostprocess-pod/) use the Windows host's OS. When Copa verifies the first layer of [Microsoft's dedicated HostProcess base](https://github.com/microsoft/windows-host-process-containers-base-image) (`v0.1.0` and `v1.0.0` under `oss/kubernetes`, or `2.0.0` under `oss/v2/kubernetes`), it stops with a nonzero exit code and directs you to update the Windows host. It does not start a build, publish an image, or update the application binary.

This check also works for a registry index with a single Windows platform plus attestations. In a mixed index, Copa preserves the HostProcess image unchanged when patching Linux siblings. A missing `os.version` alone does not identify the base. Copa cannot infer a pod's isolation mode from an ordinary Nano Server or Server Core image.

## Multi-Platform Patching Strategies

Copa offers several approaches for multi-platform patching, each optimized for different use cases:

### Report-Based Patching

Generate platform-specific vulnerability reports and patch only affected platforms:

```bash
# Generate reports for specific platforms
export IMAGE=docker.io/library/nginx:1.25.0
mkdir -p reports

# Create platform-specific reports
export PLATFORMS="linux/amd64 linux/arm64"
for platform in $PLATFORMS; do
  arch=$(echo $platform | cut -d'/' -f2 | sed 's/\//-/g')
  echo "Scanning $platform..."
  trivy image --pkg-types os --scanners vuln --ignore-unfixed \
    -f json -o reports/${arch}.json --image-src remote --platform $platform $IMAGE || \
    echo "Warning: Failed to scan $platform"
done

# Patch only platforms with reports
copa patch --image $IMAGE --report reports --tag nginx:1.25.0-patched
```

### Platform-Selective Patching

Target specific platforms:

```bash
# Patch only linux/amd64 and linux/arm64 platforms
# Rest of the platforms will be preserved unchanged
copa patch --image $IMAGE \
  --platform linux/amd64,linux/arm64 \
  --tag nginx:1.25.0-patched

# Patch all available platforms (default behavior)
copa patch --image $IMAGE --tag nginx:1.25.0-patched
```

### Comprehensive Patching

Update all platforms with the latest patches:

```bash
# Patch all platforms in the manifest list
copa patch --image $IMAGE --tag nginx:1.25.0-patched
```

### OCI Image Layouts

To patch a multi-platform image that is stored on disk as an OCI Image Layout, or to write the patched index to a layout with `--oci-dir`, see [OCI Image Layouts](./oci-layouts.md).

## Multi-Platform Command Reference

### Platform-Specific Flags

These flags are essential for multi-platform patching:

| Flag              | Description                                                     | Example                              |
| ----------------- | --------------------------------------------------------------- | ------------------------------------ |
| `--platform`      | Specifies which platforms to patch from manifest list           | `--platform linux/amd64,linux/arm64` |
| `--report`        | One report file or a directory of platform-specific reports      | `--report ./platform-reports/`       |
| `--ignore-errors` | Continue patching other platforms if one fails                  | `--ignore-errors`                    |
| `--push`          | Push all manifests and index/manifest list to registry          | `--push`                             |
| `--input-oci-layout` | Read the source image from a local [OCI Image Layout](./oci-layouts.md) | `--input-oci-layout ./input-layout`  |
| `--oci-dir`       | Export the patched image as an OCI layout directory (required with `--input-oci-layout`) | `--oci-dir ./output-directory`       |

## Multi-Platform Behavior

- **Automatic platform detection**: Copa automatically detects whether an image is multi-platform (Docker manifest list or OCI Index) or single-platform and handles them accordingly.

- **Report and platform flags**: With one report file, pass zero or one `--platform` value; an explicit value is honored and must match the report architecture, while multiple values are rejected. If it is omitted, Copa determines the platform from the report metadata and uses the host's default Linux platform only as a fallback. With a report directory, platforms are determined from the reports and `--platform` is ignored. Without a report, `--platform` can select any subset of discovered platforms.

- **Platform preservation**: When using `--platform`, only specified platforms are patched; others are preserved unchanged in a pushed index or an OCI layout.

- **VEX output**: `--output` writes one VEX document for the run, with one product per platform image Copa patched. Preserved and already up-to-date platforms are not included. See [VEX Output](output.md).

- **OCI layout export**: The `--oci-dir` flag creates a complete local OCI Image Layout containing the output index, patched platforms, and unchanged platform descriptors and blobs. Use it when not pushing to a registry. `--push` and `--oci-dir` cannot be used together.

- **Single-platform inputs**: A report directory can also be used with an ordinary single-manifest image. Copa patches its matching platform without claiming an original index.

- **Patch origin**: Newly patched OCI manifests and their image-config labels record `sh.copa.patch.origin.kind`, `sh.copa.patch.origin.name`, and `sh.copa.patch.origin.digest`. They identify the original non-Copa image that was patched: kind `image-ref`, its name, and the digest of the exact platform manifest. A patched index also records the original index when every output platform maps to it. Re-patching records the same original, so every generation points directly to it, when Copa can read that original: with your credentials only in the same repository as the image being patched, and anonymously from a public registry otherwise (see [Quick Start](quick-start.md)). These fields describe content identity, not authenticated provenance. Application-owned `org.opencontainers.image.base.*` metadata and unchanged platforms are left as they are. The `oci-layout` kind (a digest, an optional portable name, and never a local path) is reserved for OCI layout input; Copa doesn't produce it yet, so images patched from `--input-oci-layout` record no patch origin. On an older BuildKit server without image-blob support, a remote-only single-platform source can record its index digest. For the BuildKit frontend, see [patch origin metadata](docker-build.md#patch-origin-metadata).

  Copa validates the selected patch origins before patching. If a recorded original can't be recovered by its digest, or recovery fails during patching, Copa returns an error even with `--ignore-errors` and doesn't publish the final index; restore the original and retry. The exception is a recorded original in another repository that is not publicly readable: Copa can't read it without credentials the image doesn't carry, so it patches the image as supplied, from the layers recorded in the image when it can, and records no origin. Platform images exported before such a failure remain available. Images patched by older Copa versions carry only the `BaseImage` label; they are re-patched as before, with a warning and no origin.

- **Source access**: Multi-platform discovery and source capture require registry or local-daemon access from the Copa process, except with `--input-oci-layout`, which reads only the layout. Gateway-only capture through an authenticated BuildKit session supports single-platform patching, including one selected child of an index.

- **Normal local image loading**: Without `--push`, Copa loads the individually patched platform images into the local runtime, also when `--oci-dir` is set. Unchanged platforms remain available from the source registry but are not loaded locally. Images patched from `--input-oci-layout` are written only to the output layout.

- **No-report platform discovery**: In comprehensive no-report mode, Copa inspects the image. A single-platform image is patched as that discovered platform; otherwise the selected or discovered multi-platform set is used.

:::note
**Report-based vs. Platform-based patching:**

- With a report directory, only platforms with vulnerability reports are patched. Other platforms pass through unchanged in the pushed index or OCI layout.

- With one report file, Copa performs a single-platform patch. An optional single `--platform` value selects that platform explicitly; otherwise Copa uses the platform in the report metadata, falling back to the host's default Linux platform only when the report does not identify one.

- When using `--platform` without a report, only the specified platforms are patched, and others are preserved unchanged in the pushed index or OCI layout.

- When using neither flag, Copa patches all available platforms if the image is multi-platform.

:::

:::warning
Copa does not transfer source signatures or attestations to newly patched subjects or copy registry referrers to the new output. OCI layout export retains embedded attestation-manifest descriptors associated with unchanged platform manifests and their referenced blobs; it does not verify or renew those attestations.

Docker schema 2 manifests and manifest lists do not define OCI annotations; consumers may discard nonstandard annotation fields even if an exporter includes them. Patch-origin annotations are therefore guaranteed only for OCI manifests, OCI indexes, and OCI layouts; Copa does not silently convert Docker-format output to OCI.
:::

## Understanding the Results
 
After a multi-platform run, Copa prints a tabular summary so you can quickly see what happened for each platform. 
A typical example looks like (including a failure case):

```text
Multi-arch patch summary:
PLATFORM        STATUS   REFERENCE                                        MESSAGE
linux/amd64     Patched  docker.io/library/nginx:1.27.1-patched-amd64     Successfully patched image (linux/amd64)
linux/arm/v7    Patched  docker.io/library/nginx:1.27.1-patched-arm-v7    Successfully patched image (linux/arm/v7)
linux/arm64     Patched  docker.io/library/nginx:1.27.1-patched-arm64     Successfully patched image (linux/arm64)
linux/386       Error    -                                                Emulation is not enabled for platform linux/386
linux/mips64le  Patched  docker.io/library/nginx:1.27.1-patched-mips64le  Successfully patched image (linux/mips64le)
linux/ppc64le   Patched  docker.io/library/nginx:1.27.1-patched-ppc64le   Successfully patched image (linux/ppc64le)
linux/s390x     Patched  docker.io/library/nginx:1.27.1-patched-s390x     Successfully patched image (linux/s390x)
```
In this example, the linux/386 platform failed with Error because QEMU emulation is not enabled on the host.
If you see a similar error, follow the steps in [Cross-Platform Emulation Setup](#cross-platform-emulation-setup) to enable emulation and then rerun the patch.

## Cross-Platform Emulation Setup

When patching images for architectures different from your host machine (e.g., patching ARM64 images on an AMD64 host), Copa uses QEMU emulation through BuildKit.

### Why Emulation is Required

#### Package Manager Execution

- Copa executes package managers (`apt`, `yum`, `apk`, `zypper`) inside the target architecture environment
- Native binaries for foreign architectures cannot run without emulation
- QEMU provides transparent binary translation

#### Architecture Compatibility

- Ensures patches are applied correctly for the target architecture
- Prevents compatibility issues between different instruction sets
- Maintains image integrity across platforms

### Setup Requirements

#### Docker Desktop Users (macOS/Windows)

**No setup required** - QEMU emulation is pre-configured and ready to use.

#### Linux

QEMU static binaries must be registered with the kernel's `binfmt_misc` handler:

```bash
# Install QEMU emulation support
docker run --privileged --rm tonistiigi/binfmt --install all

# Verify installation
ls /proc/sys/fs/binfmt_misc/qemu-*
```

For more details, see [Docker's QEMU documentation](https://docs.docker.com/build/building/multi-platform/#qemu).
