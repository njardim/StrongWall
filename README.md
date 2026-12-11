# StrongWall

StrongWall is an updated TinyWall fork.

StrongWall is a lightweight, non-intrusive, secure-by-default firewall controller and Windows Filtering Platform (WFP) service for Windows 10 (21H2+) and Windows 11 (x64, x86, and ARM64). It hardens Windows network filtering without kernel drivers, nagging popups, or external runtime dependencies.

---

## Key Capabilities & Security Architecture

- **Non-Intrusive Whitelisting & Filtered AutoLearn**: Blocks unauthorized outbound and inbound traffic by default without intrusive prompts in Normal mode. Applications can be whitelisted by executable, running process, open window, UWP package, Windows service, digitally signed wildcard path, or interactively confirmed via sequential FIFO **StrongWall AutoLearn Alert** dialogs during AutoLearn mode.
- **Hardened IPC & Privilege Boundaries**:
  - Named pipe communication (`StrongWallController`) is restricted via explicit kernel `PipeSecurity` ACLs (`NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`, `NT AUTHORITY\INTERACTIVE`) with continuous server pipe availability and a 16 MiB message cap.
  - Pipe server authentication enforces `TokenImpersonationLevel.Impersonation`, blocks internal-only service control messages over IPC, and requires verified administrator elevation for service shutdown/uninstall commands.
- **Cryptographic Configuration & Password Protection**:
  - Machine-level service configuration is encrypted at rest with Windows DPAPI (`DataProtectionScope.LocalMachine` with application-specific entropy).
  - Password locking derives keys directly on the privileged service using PBKDF2-HMAC-SHA256 (200,000 iterations, 16-byte cryptographic salt), constant-time verification (`FixedTimeEquals`), immediate UI credential buffer clearing, and exponential brute-force cooldown after 5 failed attempts.
- **Cryptographically Signed Auto-Updater**:
  - Release metadata (`update.json`) is signed and verified using **ECDSA P-256 (SHA-256)** in fail-closed mode, enforcing strict HTTPS transport, SHA-256 payload verification, and Authenticode signature validation on installer packages.
- **Low-Latency WFP Engine & Optional Boot-Time Protection**:
  - Incremental WFP filter synchronization updates only added/removed rules inside atomic WFP transactions, avoiding network glitches when modifying exceptions.
  - Instant child-process rule inheritance reacts directly to WFP drop events without polling delays.
  - Optional kernel-enforced **Boot-Time WFP Filters** protect network interfaces during early Windows startup before the user-mode service finishes initializing.
- **18 Built-In Languages**: Includes English and 17 satellite localizations (including European Portuguese `pt-PT`), dark/light/automatic UI themes, and zero external `.NET` runtime installation requirements on Windows 10 and Windows 11.

---

## Building StrongWall

### Prerequisites

- Windows 10 (21H2+) or Windows 11
- Visual Studio 2026 (version 18.0 or newer) with **.NET Framework 4.8 Targeting Pack** and C# 11 / MSBuild
- [.NET SDK 10](https://dotnet.microsoft.com/download/dotnet/10.0), 10.0.4xx feature band (the version in `global.json` or a later 10.0.4xx patch): `global.json` pins the SDK, and therefore the C# compiler, used by local, CI and release builds. This band requires Visual Studio 18.0 or newer; Visual Studio 2022 is not supported
- [WiX Toolset v3.14](https://wixtoolset.org/) (required only when building `.msi` installers)

### Visual Studio / MSBuild

1. Open `StrongWall.sln` in Visual Studio, or build from a Developer PowerShell prompt:
   ```powershell
   dotnet restore StrongWall/StrongWall.csproj
   dotnet restore StrongWall.Tests/StrongWall.Tests.csproj
   msbuild StrongWall/StrongWall.csproj /p:Configuration=Release /p:Platform=AnyCPU /p:RestorePackages=false
   msbuild StrongWall.Tests/StrongWall.Tests.csproj /p:Configuration=Release /p:Platform=AnyCPU /p:RestorePackages=false
   ```
2. Run the automated unit and security test suite:
   ```powershell
   dotnet test StrongWall.Tests/StrongWall.Tests.csproj -c Release --no-build
   ```

> **Note for Debug Builds**: When compiled in `Debug` configuration, `StrongWall.exe` expects `profiles.json` and `hosts.custom` alongside the executable in `StrongWall\bin\Debug\`. Generate `profiles.json` with:
> ```powershell
> StrongWall\bin\Debug\StrongWall.exe database-creator /source-folder StrongWall\Database /output-folder StrongWall\bin\Debug
> copy StrongWall\Resources\hosts StrongWall\bin\Debug\hosts.custom
> ```

### Full Local Packaging (`build.ps1`)

1. Copy `build-config.ini.template` to `build-config.ini` and adjust paths/certificate settings.
2. Execute `build.ps1` in PowerShell:
   ```powershell
   .\build.ps1 --skip-sign --skip-update
   ```
   Omit `--skip-sign` and `--skip-update` when building signed release installers and `update.json` descriptors.

---

## Automated CI/CD & Signed Releases (GitHub Actions)

The repository includes a complete GitHub Actions workflow at `.github/workflows/build.yml`:

- **Continuous Integration (`push`, `pull_request`, `workflow_dispatch`)**:
  - Runs on a single toolchain, GitHub's `windows-2025` image with Visual Studio 2026 (MSBuild 18, asserted by the workflow) and the .NET SDK pinned by `global.json`; release assets are produced by this same toolchain. Dependabot (`.github/dependabot.yml`) proposes the SDK's servicing patches weekly; moving to another SDK major version is a manual decision.
  - Builds `Debug` and `Release` configurations, runs the `StrongWall.Tests` MSTest suite, validates all localized `.resx` resources (`resx-optimizer /compare`), compiles `profiles.json`, builds native `StrongWall_x64.msi`, `StrongWall_x86.msi`, and `StrongWall_arm64.msi` installers plus a Portable `.zip`, and publishes `SHA256SUMS.txt` artifacts.
- **Automated GitHub Releases (tags matching `v*`, e.g. `v1.0` or `v1.0.0`)**:
  - Generate an ECDSA P-256 signing keypair once using:
    ```powershell
    StrongWall.exe update-keygen
    ```
  - Store the printed `UPDATE_SIGNING_PRIVATE_KEY` value in the repository's **Settings -> Secrets and variables -> Actions** secrets (`UPDATE_SIGNING_PRIVATE_KEY`). During `Release` builds, the workflow automatically derives and embeds the corresponding 64-byte public verification key into `StrongWall.exe` and signs `update.json` during release publishing.
  - Optional Authenticode signing is automatically enabled if `CODESIGN_PFX_BASE64`, `CODESIGN_PFX_PASSWORD`, and (optionally) `CODESIGN_TIMESTAMP_URL` secrets are configured.

---

## License

StrongWall is free and open-source software licensed under the **GNU General Public License v3.0 (GPLv3)** (or, at your option, any later version). See [`LICENSE.txt`](LICENSE.txt) for the full license text.

### Third-Party Components Included in Source

| Component | Path | License |
| --- | --- | --- |
| TaskDialog | `Microsoft.Samples/` | Microsoft Limited Public License |
| Privilege.cs | `Microsoft.Samples/` | Microsoft Research Shared Source License |
| DarkModeCS.cs | `pylorak.Windows/` | [Blue Oak Model License 1.0.0](https://blueoakcouncil.org/license/1.0.0) |