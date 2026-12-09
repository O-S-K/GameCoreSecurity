#if UNITY_EDITOR
using System;
using System.IO;
using System.Linq;
using UnityEditor;
using UnityEditor.AddressableAssets;
using UnityEditor.AddressableAssets.Build;
using UnityEditor.AddressableAssets.Settings;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;
using UnityEngine;

namespace GameCore.Security.Editor
{
    /// <summary>
    /// 1-Click Dev vs Release Build Pipeline for GameCore Security + Obfuz + Encrypted Addressables.
    /// Eliminates manual checklists:
    /// - Build Dev: Obfuz OFF, Development Build ON, fast iteration with readable stacktraces.
    /// - Build Release: IL2CPP + ARM64 + Compiled Key Vault + link.xml + Obfuz ON + Encrypted Addressables (GCSB) + auto backup symbol-mapping.xml.
    /// </summary>
    public static class SecurityBuildPipeline
    {
        public sealed class BuildSummary
        {
            public bool Succeeded;
            public string OutputPath;
            public string SymbolBackupDir;
            public string ErrorMessage;
        }

        [MenuItem("GameCore/Security/1-Click Setup All (Vault + Encrypted Addressables + Obfuz)", false, 21)]
        public static void SetupAllOneClick()
        {
            SetupAllOneClick(assembliesToObfuscate: null, forceRegenerateKeys: false);
        }

        public static void SetupAllOneClick(string[] assembliesToObfuscate, bool forceRegenerateKeys)
        {
            // 1. Security Config + Compiled XOR Key Vault (never overwrites existing key unless forced!)
            GameCoreSecurityWindow.SetupOrUpdateSecurityConfig(forceRegenerateKey: forceRegenerateKeys);

            // 2. Encrypted Addressables Builder + Encrypted_GameAssets group
            GameCoreSecurityWindow.EnableEncryptedAddressables();

            // 3. Auto-generate Obfuz / IL2CPP link.xml whitelist and sync Assets/link.xml
            SyncLinkXml();

            // 4. Configure Obfuz + EncryptionVM + SecretKey + ObfuzBootstrap.cs if installed
            if (ObfuzBridge.IsObfuzInstalled)
            {
                ObfuzBridge.ConfigureAndGenerateAll(assembliesToObfuscate, forceRegenerateSecrets: forceRegenerateKeys);
            }
            else
            {
                Debug.LogWarning("[GameCore.Security] Setup completed for Vault + Encrypted Addressables + link.xml. Install Obfuz via 'GameCore -> Security -> Setup & Build Wizard' to also enable C# obfuscation.");
            }
        }

        [MenuItem("GameCore/Security/Build Dev (Fast, Obfuz OFF)", false, 40)]
        public static void MenuBuildDev()
        {
            BuildDev();
        }

        [MenuItem("GameCore/Security/Build Release (Full Shield + Auto Backup Mapping)", false, 41)]
        public static void MenuBuildRelease()
        {
            BuildRelease(buildAndroidAppBundle: false);
        }

        public static BuildSummary BuildDev(string customOutputPath = null, bool buildAddressables = false)
        {
            var target = EditorUserBuildSettings.activeBuildTarget;
            string[] scenes = GetEnabledBuildScenes();
            if (scenes.Length == 0)
                return Fail("No enabled scenes found in Build Settings (File -> Build Profiles / Build Settings).");

            // Disable Obfuz for fast build & clean stacktraces during QA testing
            if (ObfuzBridge.IsObfuzInstalled)
                ObfuzBridge.SetObfuzEnabled(false);

            if (target == BuildTarget.Android)
                EditorUserBuildSettings.buildAppBundle = false;

            if (buildAddressables)
            {
                if (!BuildAddressablesContent(out string addrErr))
                    return Fail(addrErr);
            }

            string outputPath = string.IsNullOrEmpty(customOutputPath)
                ? GetDefaultOutputPath("Dev", target, isAppBundle: false)
                : customOutputPath;
            EnsureDirectoryForFile(outputPath);

            var options = new BuildPlayerOptions
            {
                scenes = scenes,
                locationPathName = outputPath,
                target = target,
                options = BuildOptions.Development | BuildOptions.AllowDebugging
            };

            BuildReport report = BuildPipeline.BuildPlayer(options);
            if (report.summary.result != BuildResult.Succeeded)
                return Fail($"Dev build failed: {report.summary.result} ({report.summary.totalErrors} error(s)).");

            Debug.Log($"[GameCore.Security] DEV BUILD SUCCEEDED (Obfuz OFF): '{outputPath}' ({report.summary.totalSize / (1024f * 1024f):0.00} MB)");
            return new BuildSummary
            {
                Succeeded = true,
                OutputPath = outputPath
            };
        }

        public static BuildSummary BuildRelease(bool buildAndroidAppBundle = false, string customOutputPath = null, string[] assembliesToObfuscate = null)
        {
            var target = EditorUserBuildSettings.activeBuildTarget;
            var targetGroup = BuildPipeline.GetBuildTargetGroup(target);
            var namedTarget = NamedBuildTarget.FromBuildTargetGroup(targetGroup);

            string[] scenes = GetEnabledBuildScenes();
            if (scenes.Length == 0)
                return Fail("No enabled scenes found in Build Settings (File -> Build Profiles / Build Settings).");

            // 1. Enforce Release hardening settings (IL2CPP + ARM64 on Android + Stripping >= Medium + strip GAMECORE_DEBUG)
            PlayerSettings.SetScriptingBackend(namedTarget, ScriptingImplementation.IL2CPP);
            if (PlayerSettings.GetManagedStrippingLevel(namedTarget) < ManagedStrippingLevel.Medium)
                PlayerSettings.SetManagedStrippingLevel(namedTarget, ManagedStrippingLevel.Medium);

            PlayerSettings.GetScriptingDefineSymbols(namedTarget, out string[] currentDefines);
            if (currentDefines != null && currentDefines.Contains("GAMECORE_DEBUG", StringComparer.Ordinal))
            {
                var stripped = currentDefines.Where(d => !string.Equals(d, "GAMECORE_DEBUG", StringComparison.Ordinal)).ToArray();
                PlayerSettings.SetScriptingDefineSymbols(namedTarget, stripped);
                Debug.Log("[GameCore.Security] Stripped 'GAMECORE_DEBUG' define automatically for Release build.");
            }

            if (target == BuildTarget.Android)
            {
                PlayerSettings.Android.targetArchitectures = AndroidArchitecture.ARM64;
                EditorUserBuildSettings.buildAppBundle = buildAndroidAppBundle;
            }

            // 2. Ensure Key Vault, Encrypted Addressables, and Obfuz VM + Bootstrap exist BEFORE syncing symbol rules & link.xml!
            GameCoreSecurityWindow.SetupOrUpdateSecurityConfig(forceRegenerateKey: false);
            GameCoreSecurityWindow.EnableEncryptedAddressables();

            // 3. Enable Obfuz & verify EncryptionVM + Bootstrap exist
            if (ObfuzBridge.IsObfuzInstalled)
            {
                if (!ObfuzBridge.HasGeneratedVm || !ObfuzBridge.HasSecretKeyFile || !ObfuzBridge.HasBootstrapScript)
                    ObfuzBridge.ConfigureAndGenerateAll(assembliesToObfuscate, forceRegenerateSecrets: false);
                else
                {
                    ObfuzBridge.EnsureObfuzBootstrapScript();
                    ObfuzBridge.SetObfuzEnabled(true);
                }
            }

            // 3.5. Sync IL2CPP link.xml + Obfuz Symbol-Rename Rules (after Obfuz assemblies list is finalized!)
            SyncLinkXml();

            // 3.8. Automated Pre-Build Safety Audit — abort immediately if ANY hard blocker would crash the device build!
            var audit = SecurityPreBuildAuditor.RunAudit(forReleaseBuild: true);
            if (audit.HasBlockers)
            {
                string blockers = string.Join("\n  - ", audit.Findings
                    .Where(f => f.Severity == SecurityAuditSeverity.Error)
                    .Select(f => $"[{f.Code}] {f.Title}: {f.Detail}"));
                return Fail($"Pre-Build Safety Audit blocked Release build ({audit.ErrorCount} error(s)):\n  - {blockers}");
            }
            if (audit.WarningCount > 0)
            {
                Debug.LogWarning($"[GameCore.Security] Pre-Build Safety Audit passed with {audit.WarningCount} warning(s). Open 'GameCore -> Security -> Setup & Build Wizard' to review.");
            }

            // 4. Build Encrypted Addressables (GCSB)
            if (!BuildAddressablesContent(out string addrErr))
                return Fail(addrErr);

            // 5. Build Release Player
            string outputPath = string.IsNullOrEmpty(customOutputPath)
                ? GetDefaultOutputPath("Release", target, buildAndroidAppBundle)
                : customOutputPath;
            EnsureDirectoryForFile(outputPath);

            var options = new BuildPlayerOptions
            {
                scenes = scenes,
                locationPathName = outputPath,
                target = target,
                options = BuildOptions.None
            };

            BuildReport report = BuildPipeline.BuildPlayer(options);
            if (report.summary.result != BuildResult.Succeeded)
                return Fail($"Release build failed: {report.summary.result} ({report.summary.totalErrors} error(s)).");

            // 6. Auto-archive Obfuz symbol-mapping.xml by version so crash logs are always readable later!
            string backupDir = null;
            if (ObfuzBridge.IsObfuzInstalled)
                backupDir = ObfuzBridge.BackupSymbolMapping(Application.version);

            Debug.Log(
                $"[GameCore.Security] RELEASE BUILD SUCCEEDED (IL2CPP + GCSB + Obfuz={(ObfuzBridge.IsObfuzInstalled ? "ON" : "NotInstalled")}): '{outputPath}' ({report.summary.totalSize / (1024f * 1024f):0.00} MB)" +
                (string.IsNullOrEmpty(backupDir) ? "" : $"\n  Symbol mapping archived to: '{backupDir}'"));

            return new BuildSummary
            {
                Succeeded = true,
                OutputPath = outputPath,
                SymbolBackupDir = backupDir
            };
        }

        public static void SyncLinkXml()
        {
            string whitelistPath = GameCoreSecurityWindow.GenerateObfuzWhitelistXml();
            if (!string.IsNullOrEmpty(whitelistPath) && File.Exists(whitelistPath))
            {
                File.Copy(whitelistPath, "Assets/link.xml", overwrite: true);
                AssetDatabase.Refresh();
            }
        }

        public static bool BuildAddressablesContent(out string error)
        {
            error = null;
            var settings = AddressableAssetSettingsDefaultObject.Settings;
            if (settings == null)
            {
                error = "Addressables Settings not found. Run '1-Click Setup All' first.";
                return false;
            }

            AddressableAssetSettings.BuildPlayerContent(out AddressablesPlayerBuildResult result);
            if (!string.IsNullOrEmpty(result.Error))
            {
                error = $"Addressables build failed: {result.Error}";
                return false;
            }

            return true;
        }

        public static string[] GetEnabledBuildScenes()
        {
            return EditorBuildSettings.scenes
                .Where(s => s != null && s.enabled && !string.IsNullOrEmpty(s.path))
                .Select(s => s.path)
                .ToArray();
        }

        public static string GetDefaultOutputPath(string channel, BuildTarget target, bool isAppBundle)
        {
            string product = Sanitize(Application.productName);
            string version = Sanitize(Application.version);
            string folder = Path.GetFullPath(Path.Combine("Builds", channel));

            switch (target)
            {
                case BuildTarget.Android:
                    return Path.Combine(folder, $"{product}_v{version}_{channel}.{(isAppBundle ? "aab" : "apk")}");
                case BuildTarget.StandaloneWindows:
                case BuildTarget.StandaloneWindows64:
                    return Path.Combine(folder, $"{product}_v{version}_{channel}", $"{product}.exe");
                case BuildTarget.StandaloneOSX:
                    return Path.Combine(folder, $"{product}_v{version}_{channel}.app");
                case BuildTarget.iOS:
                    return Path.Combine(folder, $"{product}_v{version}_{channel}_iOS");
                case BuildTarget.WebGL:
                    return Path.Combine(folder, $"{product}_v{version}_{channel}_WebGL");
                default:
                    return Path.Combine(folder, $"{product}_v{version}_{channel}");
            }
        }

        private static void EnsureDirectoryForFile(string filePath)
        {
            string dir = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);
        }

        private static string Sanitize(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return "Game";
            var invalid = Path.GetInvalidFileNameChars();
            return new string(text.Trim().Select(c => (invalid.Contains(c) || c == ' ') ? '_' : c).ToArray());
        }

        private static BuildSummary Fail(string message)
        {
            Debug.LogError($"[GameCore.Security] {message}");
            return new BuildSummary { Succeeded = false, ErrorMessage = message };
        }
    }
}
#endif
