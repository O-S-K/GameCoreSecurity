#if UNITY_EDITOR
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using GameCore.Abstractions;
using GameCore.UI;
using UnityEditor;
using UnityEditor.AddressableAssets;
using UnityEditor.AddressableAssets.Settings;
using UnityEditor.AddressableAssets.Settings.GroupSchemas;
using UnityEditor.Build;
using UnityEngine;
using UnityEngine.ResourceManagement.Util;

namespace GameCore.Security.Editor
{
    /// <summary>
    /// 1-Click Security Setup & Release Build Wizard (Menu: GameCore -> Security -> Setup & Build Wizard (1-Click)).
    /// Automates the entire GameCore Security + Obfuz + Encrypted Addressables workflow so developers never have to memorize manual steps:
    /// 1. 1-Click Setup All (Compiled XOR Key Vault + Encrypted Addressables GCSB + link.xml + Obfuz VM/Secret/Bootstrap)
    /// 2. 1-Click Add Folder to Encrypted_GameAssets
    /// 3. 1-Click Build Dev (Obfuz OFF, fast) vs 1-Click Build Release (IL2CPP + GCSB + Obfuz ON + auto symbol-mapping.xml backup)
    /// 4. Live Release Security Checklist with 1-click auto-fix buttons
    /// </summary>
    public sealed class GameCoreSecurityWindow : EditorWindow
    {
        public const string ConfigAssetPath = "Assets/Resources/GameCoreSecurityConfig.asset";
        private const string KeyVaultScriptPath = "Assets/Generated/GameCoreSecurityKeyVault.cs";
        private const string EncryptedBuilderAssetPath = "Assets/AddressableAssetsData/DataBuilders/EncryptedBuildScriptPacked.asset";
        private const string EncryptedGroupName = "Encrypted_GameAssets";
        private const string WhitelistOutputPath = "Assets/GameCoreSecurity_ObfuzWhitelist.xml";

        private Vector2 _scroll;
        private bool _showAdvancedSteps;
        private bool _buildAndroidAab;
        private bool _devBuildAddressables;
        private string _obfuzAssembliesCsv = string.Empty;
        private bool _assembliesInitialized;
        private SecurityAuditReport _lastAuditReport;

        [MenuItem("GameCore/Security/Setup & Build Wizard (1-Click)", false, 20)]
        [MenuItem("GameCore/Security Setup (1-Click)", false, 20)]
        public static void Open()
        {
            var win = GetWindow<GameCoreSecurityWindow>("GameCore Security");
            win.minSize = new Vector2(520f, 680f);
            win.Show();
        }

        private void OnEnable()
        {
            RefreshAssembliesCsv();
        }

        private void RefreshAssembliesCsv()
        {
            string[] current = ObfuzBridge.IsObfuzInstalled ? ObfuzBridge.GetAssembliesToObfuscate() : Array.Empty<string>();
            if (current == null || current.Length == 0)
                current = ObfuzBridge.DiscoverDefaultGameAssemblies();

            _obfuzAssembliesCsv = string.Join(", ", current);
            _assembliesInitialized = true;
        }

        private string[] ParseAssembliesCsv()
        {
            if (string.IsNullOrWhiteSpace(_obfuzAssembliesCsv))
                return ObfuzBridge.DiscoverDefaultGameAssemblies();

            return _obfuzAssembliesCsv
                .Split(new[] { ',', ';', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim())
                .Where(s => !string.IsNullOrEmpty(s))
                .Distinct(StringComparer.Ordinal)
                .ToArray();
        }

        private void OnGUI()
        {
            if (!_assembliesInitialized) RefreshAssembliesCsv();

            _scroll = EditorGUILayout.BeginScrollView(_scroll);

            EditorGUILayout.LabelField("GameCore Security — 1-Click Setup & Build Wizard", EditorStyles.boldLabel);
            EditorGUILayout.HelpBox(
                "3-Layer Protection Workflow (Zero manual steps to memorize):\n" +
                "• Setup once: Click '1-CLICK SETUP ALL' -> configures Key Vault, Encrypted Addressables (GCSB), link.xml, and Obfuz.\n" +
                "• Daily Dev: Code & Play normally in Editor. Use 'Build Dev' for fast QA builds (Obfuz OFF).\n" +
                "• Store Release / Update: Click 'Build Release' -> IL2CPP + GCSB + Obfuz ON + auto-archives symbol-mapping.xml.",
                MessageType.Info);

            EditorGUILayout.Space(8f);
            DrawQuickSetupSection();

            EditorGUILayout.Space(10f);
            DrawOneClickBuildSection();

            EditorGUILayout.Space(10f);
            DrawObfuzConfigSection();

            EditorGUILayout.Space(10f);
            DrawAdvancedFoldout();

            EditorGUILayout.Space(10f);
            DrawReleaseChecklist();

            EditorGUILayout.Space(10f);
            DrawPreBuildSafetyAuditSection();

            EditorGUILayout.Space(8f);
            EditorGUILayout.EndScrollView();
        }

        private void DrawQuickSetupSection()
        {
            EditorGUILayout.LabelField("1. First-Time Setup (Run Once Per Project)", EditorStyles.boldLabel);

            var prevBg = GUI.backgroundColor;
            GUI.backgroundColor = new Color(0.35f, 0.85f, 0.50f);
            if (GUILayout.Button("1-CLICK SETUP ALL (Vault + Encrypted Addressables + Obfuz + link.xml)", GUILayout.Height(36f)))
            {
                SecurityBuildPipeline.SetupAllOneClick(ParseAssembliesCsv(), forceRegenerateKeys: false);
                RefreshAssembliesCsv();
            }
            GUI.backgroundColor = prevBg;

            EditorGUILayout.Space(4f);
            using (new EditorGUILayout.HorizontalScope())
            {
                if (GUILayout.Button("Add Selected Folder -> 'Encrypted_GameAssets'", GUILayout.Height(26f)))
                    AddSelectedFolderToEncryptedGroup();

                if (!ObfuzBridge.IsObfuzInstalled)
                {
                    var oldBg = GUI.backgroundColor;
                    GUI.backgroundColor = new Color(1f, 0.82f, 0.35f);
                    if (GUILayout.Button("1-Click Install Obfuz (UPM)", GUILayout.Width(190f), GUILayout.Height(26f)))
                        ObfuzBridge.InstallObfuzPackage();
                    GUI.backgroundColor = oldBg;
                }
            }
        }

        private void DrawOneClickBuildSection()
        {
            EditorGUILayout.LabelField("2. 1-Click Build (Dev vs Release)", EditorStyles.boldLabel);

            bool isAndroid = EditorUserBuildSettings.activeBuildTarget == BuildTarget.Android;
            using (new EditorGUILayout.VerticalScope(EditorStyles.helpBox))
            {
                EditorGUILayout.LabelField($"Active Target: {EditorUserBuildSettings.activeBuildTarget}  |  Version: v{Application.version}  |  Package: {Application.identifier}", EditorStyles.miniLabel);

                using (new EditorGUILayout.HorizontalScope())
                {
                    _devBuildAddressables = EditorGUILayout.ToggleLeft("Rebuild Addressables on Dev Build", _devBuildAddressables, GUILayout.Width(235f));
                    if (isAndroid)
                        _buildAndroidAab = EditorGUILayout.ToggleLeft("Android Release as .aab (Play Store)", _buildAndroidAab);
                }

                EditorGUILayout.Space(4f);
                using (new EditorGUILayout.HorizontalScope())
                {
                    if (GUILayout.Button("Build DEV\n(Fast • Obfuz OFF • Readable Logs)", GUILayout.Height(40f)))
                    {
                        var res = SecurityBuildPipeline.BuildDev(buildAddressables: _devBuildAddressables);
                        if (res.Succeeded)
                            EditorUtility.RevealInFinder(res.OutputPath);
                    }

                    var prevBg = GUI.backgroundColor;
                    GUI.backgroundColor = new Color(0.40f, 0.75f, 1.0f);
                    string releaseLabel = isAndroid
                        ? (_buildAndroidAab ? "Build RELEASE .AAB\n(IL2CPP + GCSB + Obfuz + Backup Map)" : "Build RELEASE .APK\n(IL2CPP + GCSB + Obfuz + Backup Map)")
                        : "Build RELEASE\n(IL2CPP + GCSB + Obfuz + Backup Map)";

                    if (GUILayout.Button(releaseLabel, GUILayout.Height(40f)))
                    {
                        var res = SecurityBuildPipeline.BuildRelease(
                            buildAndroidAppBundle: isAndroid && _buildAndroidAab,
                            assembliesToObfuscate: ParseAssembliesCsv());
                        if (res.Succeeded)
                            EditorUtility.RevealInFinder(res.OutputPath);
                    }
                    GUI.backgroundColor = prevBg;
                }

                EditorGUILayout.Space(3f);
                using (new EditorGUILayout.HorizontalScope())
                {
                    if (GUILayout.Button("Open Builds Folder", GUILayout.Height(22f)))
                        OpenOrCreateFolder(Path.GetFullPath("Builds"));

                    if (GUILayout.Button("Open ReleaseSymbols Folder (Crash Logs)", GUILayout.Height(22f)))
                        OpenOrCreateFolder(Path.GetFullPath(ObfuzBridge.DefaultReleaseSymbolsRoot));
                }
            }
        }

        private void DrawObfuzConfigSection()
        {
            EditorGUILayout.LabelField("3. Obfuz C# Obfuscation Settings", EditorStyles.boldLabel);

            if (!ObfuzBridge.IsObfuzInstalled)
            {
                EditorGUILayout.HelpBox("Obfuz (com.code-philosophy.obfuz) is not installed yet. Click '1-Click Install Obfuz (UPM)' above to add C# symbol/constant/control-flow obfuscation.", MessageType.Warning);
                return;
            }

            using (new EditorGUILayout.VerticalScope(EditorStyles.helpBox))
            {
                using (new EditorGUILayout.HorizontalScope())
                {
                    bool enabled = ObfuzBridge.IsObfuzEnabled;
                    EditorGUILayout.LabelField($"Obfuz Pipeline Status: {(enabled ? "ENABLED (Release)" : "DISABLED (Dev)")}", EditorStyles.boldLabel);
                    if (GUILayout.Button(enabled ? "Turn OFF (Dev)" : "Turn ON (Release)", GUILayout.Width(135f)))
                        ObfuzBridge.SetObfuzEnabled(!enabled);
                }

                EditorGUILayout.Space(3f);
                EditorGUILayout.LabelField("Assemblies to Obfuscate (comma-separated):", EditorStyles.miniLabel);
                _obfuzAssembliesCsv = EditorGUILayout.TextField(_obfuzAssembliesCsv);

                using (new EditorGUILayout.HorizontalScope())
                {
                    if (GUILayout.Button("Auto-Detect Game Assemblies", GUILayout.Height(22f)))
                        _obfuzAssembliesCsv = string.Join(", ", ObfuzBridge.DiscoverDefaultGameAssemblies());

                    if (GUILayout.Button("Apply & Generate VM/Keys", GUILayout.Height(22f)))
                        ObfuzBridge.ConfigureAndGenerateAll(ParseAssembliesCsv(), forceRegenerateSecrets: false);
                }
            }
        }

        private void DrawAdvancedFoldout()
        {
            _showAdvancedSteps = EditorGUILayout.Foldout(_showAdvancedSteps, "Advanced / Individual Steps", true);
            if (!_showAdvancedSteps) return;

            using (new EditorGUILayout.VerticalScope(EditorStyles.helpBox))
            {
                var cfg = AssetDatabase.LoadAssetAtPath<GameCoreSecurityConfigSO>(ConfigAssetPath);
                using (new EditorGUILayout.HorizontalScope())
                {
                    if (GUILayout.Button("Setup/Sync Security Config", GUILayout.Height(24f)))
                        SetupOrUpdateSecurityConfig(forceRegenerateKey: cfg == null || !cfg.HasCustomKey);

                    if (GUILayout.Button("Regenerate Bundle Key (Danger)", GUILayout.Height(24f)))
                    {
                        if (EditorUtility.DisplayDialog(
                                "Regenerate Bundle Key?",
                                "Only regenerate Bundle Key for a brand-new project or a Force-Update build.\nThe save key stays the same, so existing players keep their save data.",
                                "Regenerate", "Cancel"))
                        {
                            SetupOrUpdateSecurityConfig(forceRegenerateKey: true);
                        }
                    }
                }

                using (new EditorGUILayout.HorizontalScope())
                {
                    if (GUILayout.Button("Enable Encrypted Addressables", GUILayout.Height(24f)))
                        EnableEncryptedAddressables();

                    if (GUILayout.Button("Regenerate Obfuz Whitelist & link.xml", GUILayout.Height(24f)))
                        SecurityBuildPipeline.SyncLinkXml();
                }

                if (cfg != null)
                {
                    EditorGUI.BeginDisabledGroup(true);
                    EditorGUILayout.ObjectField("Active Config", cfg, typeof(GameCoreSecurityConfigSO), false);
                    EditorGUI.EndDisabledGroup();
                }
            }
        }

        private void DrawReleaseChecklist()
        {
            EditorGUILayout.LabelField("4. Live Release Security Checklist", EditorStyles.boldLabel);

            var cfg = AssetDatabase.LoadAssetAtPath<GameCoreSecurityConfigSO>(ConfigAssetPath);
            var settings = AddressableAssetSettingsDefaultObject.Settings;
            var buildTargetGroup = EditorUserBuildSettings.selectedBuildTargetGroup;
            var namedTarget = NamedBuildTarget.FromBuildTargetGroup(buildTargetGroup);

            bool isIl2Cpp = PlayerSettings.GetScriptingBackend(namedTarget) == ScriptingImplementation.IL2CPP;
            var stripLevel = PlayerSettings.GetManagedStrippingLevel(namedTarget);
            bool stripOk = stripLevel >= ManagedStrippingLevel.Medium;
            bool hasKeyVault = File.Exists(KeyVaultScriptPath) && GameCoreSecurityConfigSO.HasCompiledKey;
            string compiledPkg = GameCoreSecurityConfigSO.ResolveCompiledPackageName();
            bool pkgMatches = !string.IsNullOrEmpty(compiledPkg) &&
                              string.Equals(compiledPkg, Application.identifier, StringComparison.Ordinal) &&
                              (cfg == null || string.IsNullOrEmpty(cfg.ExpectedPackageName));

            bool hasEncryptedBuilder = settings != null &&
                                       settings.ActivePlayerDataBuilder is EncryptedBuildScriptPackedMode;
            bool hasEncryptedGroup = settings != null && settings.groups.Any(g =>
                g != null &&
                g.GetSchema<BundledAssetGroupSchema>() is { } s &&
                s.AssetBundleProviderType.Value == typeof(EncryptedAssetBundleProvider));

            bool hasLinkXml = File.Exists("Assets/link.xml");
            bool obfuzInstalled = ObfuzBridge.IsObfuzInstalled;
            bool obfuzReady = obfuzInstalled && ObfuzBridge.HasGeneratedVm && ObfuzBridge.HasSecretKeyFile && ObfuzBridge.HasBootstrapScript;
            var leakedResources = FindLeakedResourcesAssets();
            bool noLeakedResources = leakedResources.Count == 0;

            DrawCheckRow("Scripting Backend = IL2CPP", isIl2Cpp, () =>
            {
                PlayerSettings.SetScriptingBackend(namedTarget, ScriptingImplementation.IL2CPP);
            }, "Switch IL2CPP");

            DrawCheckRow($"Managed Stripping >= Medium (current: {stripLevel})", stripOk, () =>
            {
                PlayerSettings.SetManagedStrippingLevel(namedTarget, ManagedStrippingLevel.Medium);
            }, "Set Medium");

            DrawCheckRow("Compiled XOR Key Vault exists (NO plain key in Resources)", hasKeyVault,
                () => SetupOrUpdateSecurityConfig(forceRegenerateKey: true), "Fix");

            DrawCheckRow("Addressables Active Builder = EncryptedBuildScriptPackedMode", hasEncryptedBuilder,
                EnableEncryptedAddressables, "Fix");

            DrawCheckRow("Encrypted Addressables Group ('Encrypted_GameAssets') configured", hasEncryptedGroup,
                EnableEncryptedAddressables, "Fix");

            DrawCheckRow($"Compiled ExpectedPackageName matches '{Application.identifier}' (NO plain pkg in Resources)", pkgMatches,
                () => SetupOrUpdateSecurityConfig(forceRegenerateKey: false), "Sync");

            DrawCheckRow("Assets/link.xml whitelist synced (SaveData / UIViews / Providers)", hasLinkXml,
                SecurityBuildPipeline.SyncLinkXml, "Generate");

            DrawCheckRow("Obfuz installed + EncryptionVM + SecretKey + ObfuzBootstrap.cs", obfuzReady, () =>
            {
                if (!obfuzInstalled) ObfuzBridge.InstallObfuzPackage();
                else ObfuzBridge.ConfigureAndGenerateAll(ParseAssembliesCsv(), forceRegenerateSecrets: false);
            }, obfuzInstalled ? "Fix" : "Install");

            DrawCheckRow(
                noLeakedResources
                    ? "No Art/Audio/Prefab assets leaked inside Assets/**/Resources/"
                    : $"Found {leakedResources.Count} unencrypted asset(s) in Resources/ (AssetRipper can extract!)",
                noLeakedResources,
                () =>
                {
                    var preview = string.Join("\n  - ", leakedResources.Take(30));
                    Debug.LogWarning($"[GameCore.Security] Assets inside Resources/ cannot be encrypted by Addressables ({leakedResources.Count} found):\n  - {preview}\nMove them out of Resources/ and into 'Encrypted_GameAssets'!");
                },
                "Show List");

            PlayerSettings.GetScriptingDefineSymbols(namedTarget, out string[] defines);
            bool hasDebugDefine = defines != null && defines.Contains("GAMECORE_DEBUG", StringComparer.Ordinal);
            DrawCheckRow(
                "GAMECORE_DEBUG scripting define is stripped (no in-game Cheats/Console in Release)",
                !hasDebugDefine,
                () =>
                {
                    var cleaned = (defines ?? Array.Empty<string>()).Where(d => !string.Equals(d, "GAMECORE_DEBUG", StringComparison.Ordinal)).ToArray();
                    PlayerSettings.SetScriptingDefineSymbols(namedTarget, cleaned);
                },
                "Strip");
        }

        private void DrawPreBuildSafetyAuditSection()
        {
            EditorGUILayout.LabelField("5. Pre-Build Obfuz & IL2CPP Safety Audit", EditorStyles.boldLabel);
            using (new EditorGUILayout.VerticalScope("box"))
            {
                EditorGUILayout.LabelField(
                    "Catches device-breaking Obfuz/IL2CPP landmines BEFORE building (Bootstrap [ObfuzIgnore], Addressables Provider rename, link.xml DI constructors, string Invoke/SendMessage traps, plaintext Scene keys).",
                    EditorStyles.wordWrappedMiniLabel);

                using (new EditorGUILayout.HorizontalScope())
                {
                    if (GUILayout.Button("Run Pre-Build Safety Audit", GUILayout.Height(26f)))
                        _lastAuditReport = SecurityPreBuildAuditor.RunAudit(forReleaseBuild: true);

                    if (GUILayout.Button("1-Click Auto-Fix Blockers", GUILayout.Height(26f), GUILayout.Width(180f)))
                    {
                        SecurityPreBuildAuditor.AutoFixSafeIssues();
                        _lastAuditReport = SecurityPreBuildAuditor.RunAudit(forReleaseBuild: true);
                    }
                }

                if (_lastAuditReport == null) return;

                EditorGUILayout.Space(4f);
                EditorGUILayout.LabelField(
                    $"Result: {_lastAuditReport.ErrorCount} Blocker(s) | {_lastAuditReport.WarningCount} Warning(s)",
                    EditorStyles.boldLabel);

                for (int i = 0; i < _lastAuditReport.Findings.Count; i++)
                {
                    var f = _lastAuditReport.Findings[i];
                    using (new EditorGUILayout.VerticalScope("box"))
                    {
                        using (new EditorGUILayout.HorizontalScope())
                        {
                            var prev = GUI.contentColor;
                            GUI.contentColor = f.Severity == SecurityAuditSeverity.Error
                                ? new Color(1f, 0.40f, 0.40f)
                                : (f.Severity == SecurityAuditSeverity.Warning ? new Color(1f, 0.78f, 0.30f) : new Color(0.35f, 0.90f, 0.45f));
                            string badge = f.Severity == SecurityAuditSeverity.Error ? "[ERR]" : (f.Severity == SecurityAuditSeverity.Warning ? "[WARN]" : "[OK]");
                            EditorGUILayout.LabelField(badge, EditorStyles.boldLabel, GUILayout.Width(48f));
                            GUI.contentColor = prev;

                            EditorGUILayout.LabelField(f.Title, EditorStyles.boldLabel);
                            if (!string.IsNullOrEmpty(f.FilePath) && File.Exists(f.FilePath) && GUILayout.Button("Open", GUILayout.Width(54f)))
                            {
                                var asset = AssetDatabase.LoadAssetAtPath<UnityEngine.Object>(f.FilePath);
                                if (asset != null) AssetDatabase.OpenAsset(asset, Mathf.Max(1, f.LineNumber));
                                else UnityEditorInternal.InternalEditorUtility.OpenFileAtLineExternal(Path.GetFullPath(f.FilePath), Mathf.Max(1, f.LineNumber));
                            }
                        }

                        if (!string.IsNullOrEmpty(f.Detail))
                            EditorGUILayout.LabelField(f.Detail, EditorStyles.wordWrappedMiniLabel);
                    }
                }
            }
        }

        private static readonly HashSet<string> s_LeakAssetExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".png", ".jpg", ".jpeg", ".tga", ".psd", ".bmp", ".exr", ".hdr",
            ".wav", ".mp3", ".ogg", ".aiff", ".flac",
            ".prefab", ".fbx", ".obj", ".blend", ".mat", ".anim", ".controller", ".mp4", ".ttf", ".otf"
        };

        public static List<string> FindLeakedResourcesAssets()
        {
            var leaked = new List<string>();
            if (!Directory.Exists("Assets")) return leaked;

            var resourceDirs = Directory.GetDirectories("Assets", "Resources", SearchOption.AllDirectories);
            for (int d = 0; d < resourceDirs.Length; d++)
            {
                var files = Directory.GetFiles(resourceDirs[d], "*", SearchOption.AllDirectories);
                for (int f = 0; f < files.Length; f++)
                {
                    string file = files[f].Replace('\\', '/');
                    if (file.EndsWith(".meta", StringComparison.OrdinalIgnoreCase)) continue;
                    string ext = Path.GetExtension(file);
                    if (s_LeakAssetExtensions.Contains(ext))
                        leaked.Add(file);
                }
            }

            return leaked;
        }

        private static void DrawCheckRow(string label, bool passed, Action fixAction, string fixButtonText)
        {
            using (new EditorGUILayout.HorizontalScope())
            {
                var prevColor = GUI.contentColor;
                GUI.contentColor = passed ? new Color(0.35f, 0.9f, 0.45f) : new Color(1f, 0.45f, 0.4f);
                EditorGUILayout.LabelField(passed ? "[OK]" : "[!]", EditorStyles.boldLabel, GUILayout.Width(36f));
                GUI.contentColor = prevColor;

                EditorGUILayout.LabelField(label);
                if (!passed && fixAction != null && GUILayout.Button(fixButtonText, GUILayout.Width(105f)))
                    fixAction();
            }
        }

        private static void OpenOrCreateFolder(string fullPath)
        {
            if (!Directory.Exists(fullPath))
                Directory.CreateDirectory(fullPath);
            EditorUtility.RevealInFinder(fullPath);
        }

        public static GameCoreSecurityConfigSO SetupOrUpdateSecurityConfig(bool forceRegenerateKey)
        {
            string dir = Path.GetDirectoryName(ConfigAssetPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);

            var cfg = AssetDatabase.LoadAssetAtPath<GameCoreSecurityConfigSO>(ConfigAssetPath);
            if (cfg == null)
            {
                cfg = CreateInstance<GameCoreSecurityConfigSO>();
                AssetDatabase.CreateAsset(cfg, ConfigAssetPath);
            }

            string existingKey = GameCoreSecurityConfigSO.ResolveActiveBundleKey();
            string existingCompiledPkg = GameCoreSecurityConfigSO.ResolveCompiledPackageName();
            bool needVaultWrite =
                forceRegenerateKey ||
                !File.Exists(KeyVaultScriptPath) ||
                string.IsNullOrEmpty(existingKey) ||
                !string.Equals(existingCompiledPkg, Application.identifier, StringComparison.Ordinal);

            if (needVaultWrite)
            {
                // Preserve existing bundle key if we are only syncing ExpectedPackageName!
                string keyToKeep = forceRegenerateKey ? null : existingKey;
                GenerateCompiledKeyVaultScript(keyToKeep, Application.identifier);
            }

            cfg.EnableBundleEncryption = true;
            // Clear plaintext ExpectedPackageName from Resources/ asset — it now lives XOR-compiled in GameCoreSecurityKeyVault.cs!
            cfg.ExpectedPackageName = string.Empty;
            cfg.EnforcePackageGuard = true;
            cfg.EnableMemoryTamperCallbacks = true;

            EditorUtility.SetDirty(cfg);
            AssetDatabase.SaveAssets();
            AssetDatabase.Refresh();
            Selection.activeObject = cfg;

            Debug.Log($"[GameCore.Security] Security Config ready at '{ConfigAssetPath}' + Compiled Key & Package Vault at '{KeyVaultScriptPath}' (zero plaintext key/package in Resources!).");
            return cfg;
        }

        public static string GenerateCompiledKeyVaultScript(string existingBundleKey = null, string expectedPackageName = null)
        {
            string dir = Path.GetDirectoryName(KeyVaultScriptPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);

            string base64Key = existingBundleKey;
            if (string.IsNullOrEmpty(base64Key))
            {
                var rawKeyBytes = new byte[32];
                using (var rng = RandomNumberGenerator.Create())
                    rng.GetBytes(rawKeyBytes);
                base64Key = Convert.ToBase64String(rawKeyBytes);
            }

            string pkgName = string.IsNullOrWhiteSpace(expectedPackageName) ? Application.identifier : expectedPackageName.Trim();

            // The save key must outlive every bundle key change, or existing players cannot read their saves.
            string saveKey = File.Exists(KeyVaultScriptPath) ? ReadSaveKey(File.ReadAllText(KeyVaultScriptPath)) : base64Key;

            CreateXorPair(base64Key, out byte[] keyMask, out byte[] keyData);
            CreateXorPair(saveKey, out byte[] saveMask, out byte[] saveData);
            CreateXorPair(pkgName, out byte[] pkgMask, out byte[] pkgData);

            // Immediately register in current Editor AppDomain so batchmode builds work without waiting for domain reload
            string capturedKey = base64Key;
            string capturedPkg = pkgName;
            GameCoreSecurityConfigSO.RegisterCompiledKeyProvider(() => capturedKey);
            GameCoreSecurityConfigSO.RegisterCompiledPackageNameProvider(() => capturedPkg);
            GameCore.GameCoreRoot.RuntimeSaveKeyProvider = () => saveKey;

            var sb = new StringBuilder(1536);
            sb.AppendLine("// Auto-generated by GameCore Security (1-Click Compiled XOR Key & Package Vault).");
            sb.AppendLine("// Compiled directly into native IL2CPP code (and obfuscated by Obfuz) — zero plaintext secrets in Resources!");
            sb.AppendLine("using System.Text;");
            sb.AppendLine("using GameCore.Security;");
            sb.AppendLine("using UnityEngine;");
            sb.AppendLine("using UnityEngine.Scripting;");
            sb.AppendLine();
            sb.AppendLine("[Preserve]");
            sb.AppendLine("internal static class GameCoreSecurityKeyVault");
            sb.AppendLine("{");
            sb.AppendLine($"    private static readonly byte[] _keyMask = {{ {FormatByteArray(keyMask)} }};");
            sb.AppendLine($"    private static readonly byte[] _keyData = {{ {FormatByteArray(keyData)} }};");
            sb.AppendLine("    // Encrypts player saves. Never change it after release.");
            sb.AppendLine($"    private static readonly byte[] _saveMask = {{ {FormatByteArray(saveMask)} }};");
            sb.AppendLine($"    private static readonly byte[] _saveData = {{ {FormatByteArray(saveData)} }};");
            sb.AppendLine($"    private static readonly byte[] _pkgMask = {{ {FormatByteArray(pkgMask)} }};");
            sb.AppendLine($"    private static readonly byte[] _pkgData = {{ {FormatByteArray(pkgData)} }};");
            sb.AppendLine();
            sb.AppendLine("#if UNITY_EDITOR");
            sb.AppendLine("    [UnityEditor.InitializeOnLoadMethod]");
            sb.AppendLine("    private static void RegisterEditor()");
            sb.AppendLine("    {");
            sb.AppendLine("        GameCoreSecurityConfigSO.RegisterCompiledKeyProvider(ReconstructKey);");
            sb.AppendLine("        GameCoreSecurityConfigSO.RegisterCompiledPackageNameProvider(ReconstructPackageName);");
            sb.AppendLine("        GameCore.GameCoreRoot.RuntimeSaveKeyProvider = ReconstructSaveKey;");
            sb.AppendLine("    }");
            sb.AppendLine("#endif");
            sb.AppendLine();
            sb.AppendLine("    [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.BeforeSceneLoad)]");
            sb.AppendLine("    private static void RegisterRuntime()");
            sb.AppendLine("    {");
            sb.AppendLine("        GameCoreSecurityConfigSO.RegisterCompiledKeyProvider(ReconstructKey);");
            sb.AppendLine("        GameCoreSecurityConfigSO.RegisterCompiledPackageNameProvider(ReconstructPackageName);");
            sb.AppendLine("        GameCore.GameCoreRoot.RuntimeSaveKeyProvider = ReconstructSaveKey;");
            sb.AppendLine("    }");
            sb.AppendLine();
            sb.AppendLine("    private static string ReconstructKey() => Decode(_keyData, _keyMask);");
            sb.AppendLine("    private static string ReconstructSaveKey() => Decode(_saveData, _saveMask);");
            sb.AppendLine("    private static string ReconstructPackageName() => Decode(_pkgData, _pkgMask);");
            sb.AppendLine();
            sb.AppendLine("    private static string Decode(byte[] data, byte[] mask)");
            sb.AppendLine("    {");
            sb.AppendLine("        var buf = new byte[data.Length];");
            sb.AppendLine("        for (int i = 0; i < buf.Length; i++)");
            sb.AppendLine("            buf[i] = (byte)(data[i] ^ mask[i]);");
            sb.AppendLine("        return Encoding.UTF8.GetString(buf);");
            sb.AppendLine("    }");
            sb.AppendLine("}");

            File.WriteAllText(KeyVaultScriptPath, sb.ToString(), new UTF8Encoding(false));
            return KeyVaultScriptPath;
        }

        /// <summary>
        /// Save key held by a generated vault script. Vaults from before the keys were split use the bundle key for saves.
        /// Throws when there is none: writing a new key instead would make every existing save unreadable.
        /// </summary>
        public static string ReadSaveKey(string vaultSource)
        {
            byte[] mask = ReadByteArray(vaultSource, "_saveMask") ?? ReadByteArray(vaultSource, "_keyMask");
            byte[] data = ReadByteArray(vaultSource, "_saveData") ?? ReadByteArray(vaultSource, "_keyData");
            if (mask == null || data == null || data.Length == 0 || mask.Length != data.Length)
                throw new InvalidOperationException(
                    $"[GameCore.Security] Cannot read the save key from '{KeyVaultScriptPath}'. Restore the file from version control, " +
                    "or delete it only if no player has a save yet.");

            for (int i = 0; i < data.Length; i++)
                data[i] ^= mask[i];
            return Encoding.UTF8.GetString(data);
        }

        private static byte[] ReadByteArray(string source, string field)
        {
            var match = Regex.Match(source, field + @"\s*=\s*\{([^}]*)\}");
            if (!match.Success) return null;
            var hex = Regex.Matches(match.Groups[1].Value, "0x([0-9A-Fa-f]{2})");
            var bytes = new byte[hex.Count];
            for (int i = 0; i < bytes.Length; i++)
                bytes[i] = Convert.ToByte(hex[i].Groups[1].Value, 16);
            return bytes;
        }

        private static void CreateXorPair(string plaintext, out byte[] mask, out byte[] data)
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(plaintext ?? string.Empty);
            mask = new byte[utf8.Length];
            data = new byte[utf8.Length];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(mask);
            for (int i = 0; i < utf8.Length; i++)
                data[i] = (byte)(utf8[i] ^ mask[i]);
        }

        private static string FormatByteArray(byte[] bytes)
        {
            var parts = new string[bytes.Length];
            for (int i = 0; i < bytes.Length; i++)
                parts[i] = $"0x{bytes[i]:X2}";
            return string.Join(", ", parts);
        }

        public static void EnableEncryptedAddressables()
        {
            SetupOrUpdateSecurityConfig(forceRegenerateKey: false);

            var settings = AddressableAssetSettingsDefaultObject.Settings;
            if (settings == null)
            {
                settings = AddressableAssetSettings.Create(
                    AddressableAssetSettingsDefaultObject.kDefaultConfigFolder,
                    AddressableAssetSettingsDefaultObject.kDefaultConfigAssetName,
                    createDefaultGroups: true,
                    isPersisted: true);
                AddressableAssetSettingsDefaultObject.Settings = settings;
            }

            string builderDir = Path.GetDirectoryName(EncryptedBuilderAssetPath);
            if (!string.IsNullOrEmpty(builderDir) && !Directory.Exists(builderDir))
                Directory.CreateDirectory(builderDir);

            var builder = AssetDatabase.LoadAssetAtPath<EncryptedBuildScriptPackedMode>(EncryptedBuilderAssetPath);
            if (builder == null)
            {
                builder = CreateInstance<EncryptedBuildScriptPackedMode>();
                AssetDatabase.CreateAsset(builder, EncryptedBuilderAssetPath);
            }

            int builderIdx = settings.DataBuilders.IndexOf(builder);
            if (builderIdx < 0)
            {
                settings.AddDataBuilder(builder);
                builderIdx = settings.DataBuilders.IndexOf(builder);
            }
            if (builderIdx >= 0)
                settings.ActivePlayerDataBuilderIndex = builderIdx;

            var group = settings.FindGroup(EncryptedGroupName);
            if (group == null)
            {
                group = settings.CreateGroup(
                    EncryptedGroupName,
                    setAsDefaultGroup: false,
                    readOnly: false,
                    postEvent: true,
                    schemasToCopy: null,
                    typeof(BundledAssetGroupSchema),
                    typeof(ContentUpdateGroupSchema));
            }

            var schema = group.GetSchema<BundledAssetGroupSchema>();
            if (schema == null) schema = group.AddSchema<BundledAssetGroupSchema>();
            schema.AssetBundleProviderType = new SerializedType { Value = typeof(EncryptedAssetBundleProvider) };

            EditorUtility.SetDirty(schema);
            EditorUtility.SetDirty(group);
            EditorUtility.SetDirty(settings);
            AssetDatabase.SaveAssets();

            Debug.Log($"[GameCore.Security] Encrypted Addressables enabled! Active Builder='{builder.Name}', Encrypted Group='{EncryptedGroupName}'.");
        }

        public static void AddSelectedFolderToEncryptedGroup()
        {
            var settings = AddressableAssetSettingsDefaultObject.Settings;
            if (settings == null || settings.FindGroup(EncryptedGroupName) == null)
                EnableEncryptedAddressables();

            settings = AddressableAssetSettingsDefaultObject.Settings;
            var group = settings.FindGroup(EncryptedGroupName);

            string folderPath = Selection.activeObject != null ? AssetDatabase.GetAssetPath(Selection.activeObject) : null;
            if (string.IsNullOrEmpty(folderPath) || !AssetDatabase.IsValidFolder(folderPath))
            {
                EditorUtility.DisplayDialog("GameCore Security", "Please select a folder inside the Project window first (e.g. Assets/Art or Assets/Prefabs).", "OK");
                return;
            }

            string[] guids = AssetDatabase.FindAssets("", new[] { folderPath });
            int added = 0;
            for (int i = 0; i < guids.Length; i++)
            {
                string path = AssetDatabase.GUIDToAssetPath(guids[i]);
                if (AssetDatabase.IsValidFolder(path) || path.EndsWith(".cs", StringComparison.OrdinalIgnoreCase))
                    continue;

                var entry = settings.CreateOrMoveEntry(guids[i], group, readOnly: false, postEvent: false);
                if (entry != null)
                {
                    entry.address = Path.GetFileNameWithoutExtension(path);
                    added++;
                }
            }

            settings.SetDirty(AddressableAssetSettings.ModificationEvent.EntryMoved, null, true);
            AssetDatabase.SaveAssets();
            Debug.Log($"[GameCore.Security] Added {added} asset(s) from '{folderPath}' into '{EncryptedGroupName}'.");
        }

        public const string ObfuzSymbolRulesPath = "Assets/Obfuz/GameCoreObfuzSymbolRules.xml";

        public static string GenerateObfuzWhitelistXml()
        {
            var preservedForLinker = new SortedDictionary<string, SortedSet<string>>(StringComparer.Ordinal);
            var preservedForObfuzNames = new SortedDictionary<string, SortedSet<string>>(StringComparer.Ordinal);
            var obfuzTargets = new HashSet<string>(ObfuzBridge.GetAssembliesToObfuscate(), StringComparer.Ordinal);
            var assemblies = AppDomain.CurrentDomain.GetAssemblies();

            for (int i = 0; i < assemblies.Length; i++)
            {
                var asm = assemblies[i];
                string asmName = asm.GetName().Name;
                if (string.IsNullOrEmpty(asmName)) continue;
                if (asmName.StartsWith("System", StringComparison.Ordinal) ||
                    asmName.StartsWith("Unity", StringComparison.Ordinal) ||
                    asmName.StartsWith("mscorlib", StringComparison.Ordinal) ||
                    asmName.StartsWith("Mono.", StringComparison.Ordinal) ||
                    asmName.StartsWith("netstandard", StringComparison.Ordinal) ||
                    asmName.Contains("Editor") ||
                    asmName.Contains(".Tests") ||
                    asmName.StartsWith("nunit", StringComparison.OrdinalIgnoreCase))
                    continue;

                Type[] types;
                try { types = asm.GetTypes(); }
                catch { continue; }

                for (int t = 0; t < types.Length; t++)
                {
                    var type = types[t];
                    if (type == null || string.IsNullOrEmpty(type.FullName) || type.FullName.Contains("<"))
                        continue;

                    bool isReflectionNameSensitive =
                        typeof(IVersionedData).IsAssignableFrom(type) ||
                        typeof(UIViewBase).IsAssignableFrom(type) ||
                        typeof(UnityEngine.ResourceManagement.ResourceProviders.ResourceProviderBase).IsAssignableFrom(type) ||
                        type == typeof(UICatalogSO) ||
                        type == typeof(GameCoreSecurityConfigSO) ||
                        type == typeof(EncryptedAssetBundleProvider) ||
                        type.Name == "ObfuzBootstrap" ||
                        type.Name == "GeneratedEncryptionVirtualMachine" ||
                        (type.IsDefined(typeof(SerializableAttribute), false) &&
                         (type.Name.EndsWith("SaveData", StringComparison.Ordinal) ||
                          type.Name.EndsWith("Config", StringComparison.Ordinal) ||
                          type.Name.EndsWith("Dto", StringComparison.Ordinal) ||
                          type.Name.EndsWith("Model", StringComparison.Ordinal)));

                    // Preserve constructors & runtime-init hooks under IL2CPP ManagedStrippingLevel.Medium/High,
                    // while STILL letting Obfuz obfuscate their class/method names (e.g. GameCoreSecurityKeyVault.ReconstructKey)!
                    bool isDiOrBootstrapLinkerOnly =
                        type.Name == "GameCoreSecurityKeyVault" ||
                        (!type.IsAbstract && !type.IsInterface && type.IsClass &&
                         (asmName.StartsWith("GameCore.", StringComparison.Ordinal) || asmName == "Assembly-CSharp") &&
                         (type.Name.EndsWith("Controller", StringComparison.Ordinal) ||
                          type.Name.EndsWith("Engine", StringComparison.Ordinal) ||
                          type.Name.EndsWith("State", StringComparison.Ordinal) ||
                          type.Name.EndsWith("StateMachine", StringComparison.Ordinal) ||
                          type.Name.EndsWith("Repository", StringComparison.Ordinal) ||
                          type.Name.EndsWith("Presenter", StringComparison.Ordinal) ||
                          type.Name.EndsWith("Handler", StringComparison.Ordinal) ||
                          type.Name.EndsWith("Service", StringComparison.Ordinal) ||
                          type.Name.EndsWith("Migrator", StringComparison.Ordinal) ||
                          type.Name.EndsWith("Bootstrapper", StringComparison.Ordinal)));

                    if (isReflectionNameSensitive || isDiOrBootstrapLinkerOnly)
                    {
                        if (!preservedForLinker.TryGetValue(asmName, out var set))
                            preservedForLinker[asmName] = set = new SortedSet<string>(StringComparer.Ordinal);
                        set.Add(type.FullName);
                    }

                    if (isReflectionNameSensitive && obfuzTargets.Contains(asmName))
                    {
                        if (!preservedForObfuzNames.TryGetValue(asmName, out var obSet))
                            preservedForObfuzNames[asmName] = obSet = new SortedSet<string>(StringComparer.Ordinal);
                        obSet.Add(type.FullName);
                    }
                }
            }

            // 1. Write Unity IL2CPP link.xml (preserves constructors & reflection targets against IL2CPP stripping)
            var sb = new StringBuilder(4096);
            sb.AppendLine("<!-- Auto-generated by GameCore Security (1-Click IL2CPP Preservation Whitelist) -->");
            sb.AppendLine("<linker>");
            foreach (var kv in preservedForLinker)
            {
                sb.AppendLine($"  <assembly fullname=\"{kv.Key}\">");
                foreach (var typeName in kv.Value)
                    sb.AppendLine($"    <type fullname=\"{typeName}\" preserve=\"all\" />");
                sb.AppendLine("  </assembly>");
            }
            sb.AppendLine("</linker>");
            File.WriteAllText(WhitelistOutputPath, sb.ToString(), new UTF8Encoding(false));

            // 2. Write TRUE Obfuz Symbol-Rename Exclusion XML (so Obfuz NEVER renames Addressables providers / SaveData JSON fields!)
            if (ObfuzBridge.IsObfuzInstalled && preservedForObfuzNames.Count > 0)
            {
                string ruleDir = Path.GetDirectoryName(ObfuzSymbolRulesPath);
                if (!string.IsNullOrEmpty(ruleDir) && !Directory.Exists(ruleDir))
                    Directory.CreateDirectory(ruleDir);

                var obSb = new StringBuilder(2048);
                obSb.AppendLine("<!-- Auto-generated by GameCore Security (Obfuz Symbol-Rename Exclusion Rules) -->");
                obSb.AppendLine("<obfuz>");
                foreach (var kv in preservedForObfuzNames)
                {
                    obSb.AppendLine($"  <assembly name=\"{kv.Key}\">");
                    foreach (var typeName in kv.Value)
                        obSb.AppendLine($"    <type name=\"{typeName}\" obName=\"false\" applyToMembers=\"all\" />");
                    obSb.AppendLine("  </assembly>");
                }
                obSb.AppendLine("</obfuz>");
                File.WriteAllText(ObfuzSymbolRulesPath, obSb.ToString(), new UTF8Encoding(false));
                ObfuzBridge.RegisterSymbolRuleFile(ObfuzSymbolRulesPath);
            }

            AssetDatabase.Refresh();
            Debug.Log($"[GameCore.Security] Generated IL2CPP Whitelist ('{WhitelistOutputPath}': {preservedForLinker.Values.Sum(s => s.Count)} types) & Obfuz Symbol Rules ('{ObfuzSymbolRulesPath}': {preservedForObfuzNames.Values.Sum(s => s.Count)} name-locked types).");
            return WhitelistOutputPath;
        }
    }
}
#endif
