# GameCore Security (`com.gamecore.security`)

Standalone, optional Unity 6 UPM security extension for **GameCore Modular Framework** — provides a **1-Click Setup & Release Build Wizard** combining asset encryption, RAM anti-cheat, package integrity checking, and seamless **Obfuz** automation.

## Features
1. **1-Click Setup & Build Wizard (`GameCore -> Security -> Setup & Build Wizard (1-Click)`)**:
   - **1-Click Setup All**: Generates Compiled XOR Key Vault (`Assets/Generated/GameCoreSecurityKeyVault.cs`), configures Encrypted Addressables (`GCSB`), syncs `Assets/link.xml`, and auto-configures Obfuz (`EncryptionVM`, Secret Keys, `ObfuzBootstrap.cs`).
   - **1-Click Install Obfuz (UPM)**: Zero hard dependency — compiles cleanly with or without Obfuz installed.
   - **1-Click Build DEV vs Build RELEASE**: Automatically switches Obfuz OFF for fast QA builds and ON (with IL2CPP + ARM64 + `GCSB` Addressables + automatic `ReleaseSymbols/v<ver>/symbol-mapping.xml` archival) for Store releases.
   - **Live Release Security Checklist**: 1-click `[Fix]` buttons for every release requirement.
2. **Encrypted Addressables Bundles (`GCSB` Header)**:
   - Custom `EncryptedBuildScriptPackedMode` + `EncryptedAssetBundleProvider` + seekable SHA-256 XOR stream (`EncryptedBundleCrypto`) blocking AssetRipper / UABE / AssetStudio.
3. **Memory Anti-Cheat (`ProtectedInt`, `ProtectedFloat`, `ProtectedLong` + `SecurityEvents`)**:
   - XOR-salted in-memory structs detecting GameGuardian / Cheat Engine RAM edits.
4. **Package Integrity Guard (`AppIntegrityGuard`)**:
   - Detects repackaged clones with modified Package Names (silently skipped in Unity Editor).

## Documentation & Skills
- **AI & Developer Skill**: [SKILL.md](./SKILL.md)
- **Step-by-Step Handbook**: [English](./DOCS_WORKFLOW.md) · [Tiếng Việt](./DOCS_WORKFLOW.vi.md)
