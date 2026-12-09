---
name: gamecore-security
description: Complete 1-click security & release pipeline for Unity 6 games using com.gamecore.security + Obfuz: Encrypted Addressables Bundles (GCSB, anti-AssetRipper), Compiled XOR Key Vault, Memory Anti-Cheat (ProtectedInt/Float/Long), Package Integrity Guard, Dev/Release 1-click builds, and automatic Obfuz symbol-mapping archival.
---

# GameCore.Security + Obfuz Skill

## Architecture: Two Complementary Layers
Never confuse these two layers — they protect completely different surfaces and MUST be used together for full release protection:

1. **`com.gamecore.security` (Vault, Assets & Runtime Anti-Cheat)**
   - **Encrypted Addressables (`GCSB` header)**: Encrypts `.bundle` files (Art, Audio, Prefabs, Scenes) so AssetRipper / UABE / AssetStudio cannot open them.
   - **Compiled XOR Key Vault (`Assets/Generated/GameCoreSecurityKeyVault.cs`)**: Stores the 32-byte bundle encryption key split into XOR byte arrays inside compiled IL2CPP code (NEVER plaintext in `Resources/`).
   - **Memory Anti-Cheat (`ProtectedInt`, `ProtectedFloat`, `ProtectedLong` + `SecurityEvents`)**: XOR-salted in-memory values with tamper callbacks to block GameGuardian / Cheat Engine.
   - **Package Integrity Guard (`AppIntegrityGuard`)**: Detects repackaged clones with modified Android/iOS Package Names.
   - **Save Encryption (`GCA2`, in `GameCore.Modules`)**: AES-256-CBC + HMAC-SHA256 tamper rejection with `.bak` rollback.

2. **`Obfuz` (`com.code-philosophy.obfuz`, Build-Time C#/IL2CPP Obfuscation)**
   - Renames C# classes/methods/fields in `global-metadata.dat` (e.g. `EncryptedBundleCrypto`, `ReconstructKey`, `PuzzleBoardEngine` → `\u0024m`, `\u0024KC`).
   - Encrypts constants (including the XOR arrays in `GameCoreSecurityKeyVault`) via `GeneratedEncryptionVirtualMachine`.
   - Obfuscates control flow in `libil2cpp.so` to defeat Il2CppDumper / IDA / Ghidra.
   - **Does NOT encrypt assets/resources** and **does NOT protect RAM values** — that is why `com.gamecore.security` is required alongside Obfuz.

---

## 1-Click Editor Tooling (Zero Manual Steps to Memorize)

Open the unified dashboard in Unity Editor:
- **Menu**: `GameCore -> Security -> Setup & Build Wizard (1-Click)`

Direct top-level menu shortcuts:
- `GameCore -> Security -> 1-Click Setup All (Vault + Encrypted Addressables + Obfuz)`
- `GameCore -> Security -> Build Dev (Fast, Obfuz OFF)`
- `GameCore -> Security -> Build Release (Full Shield + Auto Backup Mapping)`

### Programmatic Editor APIs (for CI / Batchmode / Custom Tools)
```csharp
using GameCore.Security.Editor;

// 1. First-time setup (idempotent — preserves existing keys unless forceRegenerateKeys: true)
SecurityBuildPipeline.SetupAllOneClick(
    assembliesToObfuscate: new[] { "Assembly-CSharp", "GameCore.Security", "MyGame.Gameplay" },
    forceRegenerateKeys: false);

// 2. Install Obfuz UPM package via code if missing
if (!ObfuzBridge.IsObfuzInstalled)
    ObfuzBridge.InstallObfuzPackage();

// 3. Toggle Obfuz between Dev and Release
ObfuzBridge.SetObfuzEnabled(false); // Dev
ObfuzBridge.SetObfuzEnabled(true);  // Release

// 4. 1-Click Dev Build (Obfuz OFF, Development Build ON)
var devResult = SecurityBuildPipeline.BuildDev();

// 5. 1-Click Release Build (IL2CPP + ARM64 + GCSB Addressables + Obfuz ON + Auto Backup symbol-mapping.xml)
var relResult = SecurityBuildPipeline.BuildRelease(buildAndroidAppBundle: true);
```

---

## Runtime APIs (Daily Coding — 3 Habits)

### 1. Memory Anti-Cheat (`ProtectedInt` / `ProtectedFloat` / `ProtectedLong`)
Use ONLY for sensitive stats (currency, gems, HP, damage, score, cooldowns). Do NOT wrap tight loop counters or Transform coordinates.
```csharp
using GameCore.Security;

private ProtectedInt _gold = 500;
private ProtectedFloat _attackDamage = 25f;
private ProtectedLong _highScore = 0L;

_gold += 100;           // Implicit operators work like normal primitives
int display = _gold;    // Triggers SecurityEvents.OnViolationDetected if RAM was edited
```

### 2. Boot Integrity Guard & Silent Tamper Reaction
Call once in your game's `Bootstrapper`:
```csharp
using GameCore.Security;

SecurityEvents.OnViolationDetected += violation =>
{
    // Prefer silent degradation (disable leaderboard / competitive rewards / flag analytics)
    // instead of an obvious "HACK DETECTED" popup that tells cheaters where to patch.
    DisableLeaderboardSubmission();
};

AppIntegrityGuard.VerifyPackageOnBoot(); // Auto-skipped in UNITY_EDITOR
```

### 3. Anti-AssetRipper Resource Rule ("Empty Boot Scene + Encrypted Addressables")
Unity Engine reads Build Settings Scenes (`level0`, `sharedassets0.assets`) and `Resources/` directly in C++, which C# cannot encrypt.
- To prevent AssetRipper from extracting ANY game assets:
  1. Keep ONLY an empty `Boot.unity` scene in **Build Settings** (no art, audio, fonts, prefabs, or SO references).
  2. Put **zero** game assets in `Resources/` (only Unity/Obfuz bootstrap files).
  3. Put **all** Gameplay Scenes, UI Prefabs, Art, Audio, and Configs into the **`Encrypted_GameAssets`** Addressables group (select folder → click **`Add Selected Folder -> 'Encrypted_GameAssets'`** in the Wizard).
  4. Load gameplay scenes and assets via `Core.Scene.LoadAsync(SceneLoadRequest.Addressable("GameplayScene"))` and `Core.Assets.LoadAssetAsync<T>(key)`.

---

## Obfuz Safety Rules (Prevent Runtime Crashes)
- Any DTO / SaveData / JSON Config class serialized via `Newtonsoft.Json` or `JsonUtility` MUST preserve its field names:
  - Mark the class with `[Obfuz.ObfuzIgnore]` (when Obfuz is installed) OR keep it ending in `SaveData` / `Config` / `Dto` / `Model` + `[Serializable]` and run **`SyncLinkXml()`** (automatic on `Build Release`).
- On `MonoBehaviour` scripts, avoid `public` fields for runtime-only state (like `public int Hp;`) — Unity preserves serialized `public` field names. Use `[NonSerialized]`, `private` fields, or move runtime state into plain C# classes (`Presenter`/`Engine`/`State`) so Obfuz scrambles them completely.

---

## Release & Post-Release Update Rules (v1.0 → v1.1 → v1.2)
1. **Daily Editor Dev**: Do NOT uninstall or disable anything. Obfuz only runs during Player builds; Addressables uses fast Asset Database in Editor.
2. **QA Dev Builds**: Click **`Build DEV`** in the Wizard (automatically turns Obfuz OFF for fast builds & readable stacktraces).
3. **Store Releases & Updates**: Click **`Build RELEASE`** in the Wizard.
   - **NEVER rotate/regenerate Save Encryption Key (`StorageService`)** after launch — existing players would lose their save data!
   - **NEVER rotate Bundle Key** between remote CDN hotfixes of the same store version (only rotate on a forced Store update pointing to a new CDN prefix).
   - **ALWAYS keep `ReleaseSymbols/v<version>_<timestamp>/symbol-mapping.xml`** (archived automatically by `Build RELEASE`) so production crash logs (`$m.$KC()`) from Firebase Crashlytics / Google Play Console can be de-obfuscated.
   - Always QA-test one **Release Staging** build (installing v1.1 over v1.0) before uploading to Google Play / App Store.
