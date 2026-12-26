# GameCore Security + Obfuz Handbook (One Click — No Steps to Memorize)

**English** · [Tiếng Việt](DOCS_WORKFLOW.vi.md)

A 10-second quick reference for developers building games with **GameCore Framework + `com.gamecore.security` + Obfuz**.

---

## 1. The two security layers at a glance

| Component | Main function | Which tools does it block? |
|---|---|---|
| **`com.gamecore.security`** *(The safe)* | • Encrypts Addressables bundles (`GCSB`)<br>• Prevents RAM hacks (`ProtectedInt/Float/Long`)<br>• Prevents save tampering (`GCA2` AES+HMAC)<br>• Detects clones that change the `Package Name`<br>• Hides the key in code (`GameCoreSecurityKeyVault.cs`) | AssetRipper, UABE, AssetStudio, GameGuardian, Cheat Engine, APK Repack |
| **`Obfuz`** *(The invisibility cloak for code)* | • Removes class/method/variable names (`\u0024m`, `\u0024KC`)<br>• Encrypts constants & key byte arrays with a VM<br>• Obfuscates the control flow of `libil2cpp.so` | Il2CppDumper, IDA Pro, Ghidra, AssetRipper (Scripts tab) |

> **Why do you need BOTH?**
> `com.gamecore.security` locks **Images/Music/Scenes/RAM/Saves**, while **Obfuz** hides the **key and the decryption algorithm** inside `libil2cpp.so`.

---

## 2. The 1-Click workflow (a single window)

Open the Unity menu: **`GameCore -> Security -> Setup & Build Wizard (1-Click)`**

### A. Do this ONCE when creating a new project
1. If Obfuz is not installed yet → click the yellow **`1-Click Install Obfuz (UPM)`** button (wait for Unity to finish downloading).
2. Enter or click **`Auto-Detect Game Assemblies`** to choose the game code assemblies you want to obfuscate.
3. Click the biggest green button: **`1-CLICK SETUP ALL (Vault + Encrypted Addressables + Obfuz + link.xml)`**.
   - Creates `GameCoreSecurityConfig.asset` + `Assets/Generated/GameCoreSecurityKeyVault.cs` (no plain-text key is stored in `Resources/`).
   - Enables `EncryptedBuildScriptPackedMode` + creates the `Encrypted_GameAssets` group.
   - Creates `Assets/link.xml`.
   - Configures Obfuz + generates `GeneratedEncryptionVirtualMachine.cs` + the Secret Key + `Assets/Obfuz/ObfuzBootstrap.cs`.
4. Select each asset folder (`Art/`, `Audio/`, `Prefabs/`, `Scenes/`...) in the Project window → click **`Add Selected Folder -> 'Encrypted_GameAssets'`**.

### B. Everyday coding in the Unity Editor
- **Just code & press Play as usual** — there is NO need to disable or remove anything!
- Remember only **3 coding habits**:
  1. Money / Gold / Gems / Score / Health → use `ProtectedInt`, `ProtectedFloat`, `ProtectedLong`.
  2. In your game's startup script (`Bootstrapper`), call `AppIntegrityGuard.VerifyPackageOnBoot();` and subscribe with `SecurityEvents.OnViolationDetected += ...;`.
  3. To keep AssetRipper from extracting your assets:
     - Keep only **1 empty scene, `Boot.unity`**, in `Build Settings`.
     - Put all gameplay scenes, UI prefabs, art and audio in `Encrypted_GameAssets` and load them through `Core.Scene` / `Core.Assets`.
     - Remember to add `[Obfuz.ObfuzIgnore]` to SaveData/Config JSON classes (or give them names ending in `SaveData`/`Config`/`Dto`/`Model`).

### C. Builds for internal QA (Dev Build)
- Open the Wizard → click **`Build DEV (Fast • Obfuz OFF • Readable Logs)`**
  - The tool turns Obfuz off, enables Development Build and writes the output to `Builds/Dev/` — fast builds, with crash logs that clearly show method names & line numbers.

### D. Store release builds (Release v1.0, v1.1, v1.2...)
- Open the Wizard → check that every item in section **4. Live Release Security Checklist** is green `[OK]` (for any red `[!]` line, click the **`Fix`** button right next to it).
- If you are uploading to Google Play, also tick **`Android Release as .aab (Play Store)`**.
- Click the blue button: **`Build RELEASE (IL2CPP + GCSB + Obfuz + Backup Map)`**.
  - The tool does all 6 things automatically:
    1. Enables `IL2CPP + ARM64 + Stripping >= Medium`.
    2. Syncs `GameCoreSecurityKeyVault` + `Encrypted Addressables` + `Assets/link.xml`.
    3. Sets **Obfuz = ON** (generates the VM/Bootstrap if missing).
    4. Builds all Addressables encrypted with the **`GCSB`** header.
    5. Builds the `.apk` / `.aab` file into `Builds/Release/`.
    6. **Automatically backs up `symbol-mapping.xml`** to `ReleaseSymbols/v<Version>_<DateTime>/` so you can later decode crash logs from Google Play Console / Firebase Crashlytics!

---

## 3. Critical rules when shipping an update (v1.0 → v1.1)

1. **Do NOT click `Regenerate Bundle Key`** if the game uses Remote CDN Hotfixes within the same version; (the save key is stored separately in `GameCoreSecurityKeyVault.cs` and survives it; keep that file in version control); and **NEVER change the `Save Encryption Key`** (in `StorageService`) after releasing to the store — existing players would lose all their save files!
2. **Adding new assets in v1.1?** Select the new folder → click **`Add Selected Folder -> 'Encrypted_GameAssets'`**.
3. **Always keep the `ReleaseSymbols/` folder** (store it on your team's Google Drive/internal NAS; do not push it to a public git repository) so you can decode `$m.$KC()` stack traces when crashes happen in the wild.
4. **Always test a Release Staging build** (install v1.1 over v1.0 on a real phone) before you click Publish on the store, to make sure old save files load correctly and no JSON class was renamed by Obfuz by mistake.

---

## 4. Troubleshooting

| Symptom | Cause | Quick fix |
|---|---|---|
| AssetRipper still shows images/UI/audio | The assets are in `Resources/`, or were dragged directly into a scene listed in `Build Settings` (`level0`, `sharedassets0.assets`) | Switch to an empty `Boot.unity` + move all gameplay scenes & assets into `Encrypted_GameAssets`. |
| The Dummy DLL still shows class names from another assembly | That assembly is not in Obfuz's `Assemblies to Obfuscate` list | Open the Wizard → section 3 → click **`Auto-Detect Game Assemblies`** → **`Apply & Generate VM/Keys`**. |
| The Release build crashes when reading JSON / SaveData | Obfuz renamed fields in a JSON DTO class | Add `[Obfuz.ObfuzIgnore]` to that DTO class, or click **`Regenerate Obfuz Whitelist & link.xml`**. |
| Crashlytics shows unreadable `$a.$b.$KC()` errors | The stack trace comes from a Release build with Obfuz | Open the matching `ReleaseSymbols/v<version>/symbol-mapping.xml` to look up the original method names. |
| Players who install v1.1 lose their old saves | The Save Encryption Key changed between the two builds | Keep the same original Save Key across every update! |
