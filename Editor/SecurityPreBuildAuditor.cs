#if UNITY_EDITOR
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using UnityEditor;
using UnityEditor.Build;
using UnityEngine;

namespace GameCore.Security.Editor
{
    public enum SecurityAuditSeverity
    {
        Pass = 0,
        Warning = 1,
        Error = 2
    }

    public sealed class SecurityAuditFinding
    {
        public SecurityAuditSeverity Severity;
        public string Code;
        public string Title;
        public string Detail;
        public string FilePath;
        public int LineNumber;
    }

    public sealed class SecurityAuditReport
    {
        public readonly List<SecurityAuditFinding> Findings = new(16);

        public int ErrorCount => Findings.Count(f => f.Severity == SecurityAuditSeverity.Error);
        public int WarningCount => Findings.Count(f => f.Severity == SecurityAuditSeverity.Warning);
        public bool HasBlockers => ErrorCount > 0;

        public void Add(SecurityAuditSeverity severity, string code, string title, string detail, string filePath = null, int lineNumber = 0)
        {
            Findings.Add(new SecurityAuditFinding
            {
                Severity = severity,
                Code = code,
                Title = title,
                Detail = detail,
                FilePath = filePath,
                LineNumber = lineNumber
            });
        }
    }

    /// <summary>
    /// Automated Pre-Build Obfuz & IL2CPP Safety Auditor.
    /// Catches real device-breaking landmines BEFORE a slow IL2CPP build starts:
    /// 1. Missing [ObfuzIgnore] / [Preserve] on ObfuzBootstrap.cs (chicken-and-egg boot crash)
    /// 2. EncryptedAssetBundleProvider missing from Obfuz symbol rules (Addressables fails on device!)
    /// 3. GameCoreSecurityKeyVault accidentally name-locked in Obfuz rules (leaks ReconstructKey in metadata!)
    /// 4. Missing Assets/link.xml or missing DI / Security types under ManagedStrippingLevel >= Medium
    /// 5. Reflection landmines (Invoke("..."), StartCoroutine("..."), SendMessage("..."), Type.GetType("...")) in C# code
    /// 6. Plaintext _encryptionKey leaked in Scene files or ExpectedPackageName leaked in Resources
    /// 7. Over-broad obfuscation scope (GameCore.Core / GameCore.Modules inside assembliesToObfuscate)
    /// 8. GAMECORE_DEBUG define still enabled for Release builds.
    /// </summary>
    public static class SecurityPreBuildAuditor
    {
        private static readonly Regex s_ReflectionTrapRegex = new(
            @"\b(Invoke|InvokeRepeating|StartCoroutine|SendMessage|SendMessageUpwards|BroadcastMessage)\s*\(\s*""[^""]+""|\bType\.GetType\s*\(\s*""[^""]+""",
            RegexOptions.Compiled);

        private static readonly Regex s_ScenePlainKeyRegex = new(
            @"^\s*_encryptionKey:\s*(\S+)",
            RegexOptions.Compiled | RegexOptions.Multiline);

        public static SecurityAuditReport RunAudit(bool forReleaseBuild = true)
        {
            var report = new SecurityAuditReport();
            bool obfuzInstalled = ObfuzBridge.IsObfuzInstalled;
            bool obfuzEnabled = obfuzInstalled && ObfuzBridge.IsObfuzEnabled;
            string[] obfuzAssemblies = obfuzInstalled ? ObfuzBridge.GetAssembliesToObfuscate() : Array.Empty<string>();
            string[] ruleFiles = obfuzInstalled ? ObfuzBridge.GetSymbolRuleFiles() : Array.Empty<string>();

            var cfg = AssetDatabase.LoadAssetAtPath<GameCoreSecurityConfigSO>(GameCoreSecurityWindow.ConfigAssetPath);
            bool bundleEncEnabled = cfg != null && cfg.EnableBundleEncryption;

            // 1. Obfuz Bootstrap & VM safety
            if (obfuzEnabled)
            {
                AuditObfuzBootstrap(report, ObfuzBridge.BootstrapScriptPath);

                if (!ObfuzBridge.HasGeneratedVm || !ObfuzBridge.HasSecretKeyFile)
                {
                    report.Add(SecurityAuditSeverity.Error, "OBFUZ_VM_MISSING",
                        "Obfuz EncryptionVM or SecretKeyFile missing",
                        "Run '1-Click Auto-Fix Blockers' or 'Configure & Generate VM' before building with Obfuz ON.");
                }

                // 2. EncryptedAssetBundleProvider MUST be excluded from Obfuz symbol renaming!
                if (bundleEncEnabled && obfuzAssemblies.Contains("GameCore.Security", StringComparer.Ordinal))
                {
                    AuditObfuzSymbolRules(report, ruleFiles);
                }

                // 3. Warn if core framework assemblies are accidentally added to Obfuz
                for (int i = 0; i < obfuzAssemblies.Length; i++)
                {
                    string a = obfuzAssemblies[i];
                    if (string.Equals(a, "GameCore.Core", StringComparison.Ordinal) ||
                        string.Equals(a, "GameCore.Modules", StringComparison.Ordinal) ||
                        string.Equals(a, "GameCore.Debug", StringComparison.Ordinal))
                    {
                        report.Add(SecurityAuditSeverity.Warning, "OBFUZ_BROAD_SCOPE",
                            $"Framework assembly '{a}' is in Obfuz scope",
                            "Best practice: keep GameCore.Core / GameCore.Modules out of Obfuz and only obfuscate gameplay + GameCore.Security to minimize reflection risk.");
                    }
                }
            }
            else
            {
                report.Add(SecurityAuditSeverity.Pass, "OBFUZ_OFF",
                    "Obfuz is currently OFF (Dev / Safe Soft-Launch mode)",
                    "Zero Obfuz symbol-rename risk. Enable Obfuz when ready for hardened Release builds.");
            }

            // 4. IL2CPP link.xml safety
            var buildTargetGroup = EditorUserBuildSettings.selectedBuildTargetGroup;
            var namedTarget = NamedBuildTarget.FromBuildTargetGroup(buildTargetGroup);
            var stripLevel = PlayerSettings.GetManagedStrippingLevel(namedTarget);
            AuditLinkXml(report, "Assets/link.xml", stripLevel, bundleEncEnabled);

            // 5. Reflection landmines in Assets/**/*.cs (only critical when Obfuz is enabled, still useful warning otherwise)
            if (Directory.Exists("Assets"))
            {
                AuditReflectionTrapsInDirectory(report, "Assets", obfuzEnabled);
            }

            // 6. Plaintext secret leaks in Scenes & Resources
            if (Directory.Exists("Assets"))
            {
                AuditScenePlaintextKeys(report, "Assets");
            }

            if (cfg != null && !string.IsNullOrWhiteSpace(cfg.ExpectedPackageName))
            {
                report.Add(SecurityAuditSeverity.Warning, "PLAIN_PKG_IN_RESOURCES",
                    "Plaintext ExpectedPackageName found in Resources/GameCoreSecurityConfig.asset",
                    "Sync Compiled Key Vault so ExpectedPackageName is XOR-compiled into IL2CPP instead of readable in Resources.",
                    GameCoreSecurityWindow.ConfigAssetPath);
            }

            // 7. Release GAMECORE_DEBUG check
            if (forReleaseBuild)
            {
                PlayerSettings.GetScriptingDefineSymbols(namedTarget, out string[] defines);
                if (defines != null && defines.Contains("GAMECORE_DEBUG", StringComparer.Ordinal))
                {
                    report.Add(SecurityAuditSeverity.Error, "DEBUG_DEFINE_ACTIVE",
                        "'GAMECORE_DEBUG' define is still active!",
                        "Remove GAMECORE_DEBUG (or build via SecurityBuildPipeline.BuildRelease) so Debug Suite is 100% stripped from Release builds.");
                }
            }

            if (report.ErrorCount == 0 && report.WarningCount == 0)
            {
                report.Add(SecurityAuditSeverity.Pass, "ALL_CLEAR",
                    "All Obfuz, IL2CPP, Reflection & Secret-Leak safety checks passed!",
                    "Safe to proceed with Release build & device smoke test.");
            }

            return report;
        }

        public static void AutoFixSafeIssues()
        {
            GameCoreSecurityWindow.SetupOrUpdateSecurityConfig(forceRegenerateKey: false);
            if (ObfuzBridge.IsObfuzInstalled)
                ObfuzBridge.EnsureObfuzBootstrapScript();
            SecurityBuildPipeline.SyncLinkXml();
            Debug.Log("[GameCore.Security] Auto-fixed ObfuzBootstrap [ObfuzIgnore], Assets/link.xml, and GameCoreObfuzSymbolRules.xml.");
        }

        // Pure testable helpers (used by both live audit and EditMode unit tests!)
        public static void AuditObfuzBootstrap(SecurityAuditReport report, string bootstrapPath)
        {
            if (string.IsNullOrEmpty(bootstrapPath) || !File.Exists(bootstrapPath))
            {
                report.Add(SecurityAuditSeverity.Error, "OBFUZ_BOOTSTRAP_MISSING",
                    "ObfuzBootstrap.cs is missing",
                    "Without ObfuzBootstrap.cs initializing EncryptionVM at AfterAssembliesLoaded, an Obfuz build will crash on startup.",
                    bootstrapPath);
                return;
            }

            string code = File.ReadAllText(bootstrapPath);
            if (!code.Contains("ObfuzIgnore"))
            {
                report.Add(SecurityAuditSeverity.Error, "OBFUZ_BOOTSTRAP_NO_IGNORE",
                    "ObfuzBootstrap.cs is missing [ObfuzIgnore]",
                    "Obfuz may encrypt the secret-key path string inside ObfuzBootstrap itself before the VM initializes -> boot crash!",
                    bootstrapPath);
            }
            if (!code.Contains("Preserve"))
            {
                report.Add(SecurityAuditSeverity.Warning, "OBFUZ_BOOTSTRAP_NO_PRESERVE",
                    "ObfuzBootstrap.cs is missing [Preserve]",
                    "Add [UnityEngine.Scripting.Preserve] so IL2CPP Medium/High stripping never removes SetUpStaticSecretKey().",
                    bootstrapPath);
            }
        }

        public static void AuditObfuzSymbolRules(SecurityAuditReport report, string[] ruleFiles)
        {
            bool providerLocked = false;
            bool keyVaultOverExposed = false;
            string overExposedFile = null;

            if (ruleFiles != null)
            {
                for (int i = 0; i < ruleFiles.Length; i++)
                {
                    string f = ruleFiles[i];
                    if (string.IsNullOrWhiteSpace(f) || !File.Exists(f)) continue;
                    string xml = File.ReadAllText(f);
                    if (xml.Contains("EncryptedAssetBundleProvider") && xml.Contains("obName=\"false\""))
                        providerLocked = true;
                    if (xml.Contains("GameCoreSecurityKeyVault") && xml.Contains("applyToMembers=\"all\""))
                    {
                        keyVaultOverExposed = true;
                        overExposedFile = f;
                    }
                }
            }

            if (!providerLocked)
            {
                report.Add(SecurityAuditSeverity.Error, "OBFUZ_PROVIDER_RENAMED",
                    "EncryptedAssetBundleProvider is NOT protected in Obfuz Symbol Rules!",
                    "Obfuz will rename EncryptedAssetBundleProvider -> Addressables catalog.bin will fail to load encrypted bundles on device! Click '1-Click Auto-Fix Blockers'.",
                    GameCoreSecurityWindow.ObfuzSymbolRulesPath);
            }

            if (keyVaultOverExposed)
            {
                report.Add(SecurityAuditSeverity.Warning, "OBFUZ_KEYVAULT_EXPOSED",
                    "GameCoreSecurityKeyVault has applyToMembers='all' in Obfuz rules",
                    "Remove GameCoreSecurityKeyVault from Obfuz symbol rules so ReconstructKey/ReconstructPackageName are obfuscated in global-metadata.dat.",
                    overExposedFile);
            }
        }

        public static void AuditLinkXml(SecurityAuditReport report, string linkXmlPath, ManagedStrippingLevel stripLevel, bool bundleEncEnabled)
        {
            if (stripLevel < ManagedStrippingLevel.Medium)
                return;

            if (string.IsNullOrEmpty(linkXmlPath) || !File.Exists(linkXmlPath))
            {
                report.Add(SecurityAuditSeverity.Error, "LINK_XML_MISSING",
                    $"Assets/link.xml missing while ManagedStrippingLevel = {stripLevel}",
                    "IL2CPP will strip DI-constructed classes (ServiceContainer.Register<T>/Create<T>) and crash on device boot! Click '1-Click Auto-Fix Blockers'.",
                    linkXmlPath);
                return;
            }

            string xml = File.ReadAllText(linkXmlPath);
            if (bundleEncEnabled && !xml.Contains("EncryptedAssetBundleProvider"))
            {
                report.Add(SecurityAuditSeverity.Error, "LINK_XML_NO_PROVIDER",
                    "Assets/link.xml does not preserve EncryptedAssetBundleProvider",
                    "Regenerate whitelist so IL2CPP keeps EncryptedAssetBundleProvider intact.",
                    linkXmlPath);
            }

            if (xml.Contains(".Tests"))
            {
                report.Add(SecurityAuditSeverity.Warning, "LINK_XML_HAS_TESTS",
                    "Assets/link.xml references a .Tests assembly",
                    "Regenerate whitelist to keep Editor/Test assemblies out of player link.xml.",
                    linkXmlPath);
            }
        }

        public static void AuditReflectionTrapsInDirectory(SecurityAuditReport report, string rootDir, bool obfuzEnabled)
        {
            var files = Directory.GetFiles(rootDir, "*.cs", SearchOption.AllDirectories);
            int reported = 0;
            for (int i = 0; i < files.Length && reported < 12; i++)
            {
                string f = files[i].Replace('\\', '/');
                if (f.Contains("/Editor/") || f.Contains("/Tests/") || f.Contains("GeneratedEncryptionVirtualMachine"))
                    continue;

                string[] lines;
                try { lines = File.ReadAllLines(f); }
                catch { continue; }

                for (int l = 0; l < lines.Length && reported < 12; l++)
                {
                    string trimmed = lines[l].TrimStart();
                    if (trimmed.StartsWith("//") || trimmed.StartsWith("*")) continue;

                    var m = s_ReflectionTrapRegex.Match(lines[l]);
                    if (!m.Success) continue;

                    reported++;
                    report.Add(SecurityAuditSeverity.Warning, "REFLECTION_STRING_CALL",
                        $"String-based reflection call '{m.Value}' ({Path.GetFileName(f)}:{l + 1})",
                        obfuzEnabled
                            ? "Obfuz may rename the target method/type! Replace with direct call / UniTask / lambda or mark target with [ObfuzIgnore]."
                            : "Potential Obfuz landmine if you enable obfuscation later. Prefer direct method references / UniTask.",
                        f, l + 1);
                }
            }
        }

        public static void AuditScenePlaintextKeys(SecurityAuditReport report, string rootDir)
        {
            var scenes = Directory.GetFiles(rootDir, "*.unity", SearchOption.AllDirectories);
            for (int i = 0; i < scenes.Length; i++)
            {
                string scenePath = scenes[i].Replace('\\', '/');
                string content;
                try { content = File.ReadAllText(scenePath); }
                catch { continue; }

                var m = s_ScenePlainKeyRegex.Match(content);
                if (m.Success && !string.IsNullOrWhiteSpace(m.Groups[1].Value))
                {
                    report.Add(SecurityAuditSeverity.Warning, "SCENE_PLAIN_KEY",
                        $"Plaintext '_encryptionKey' set in Scene '{Path.GetFileName(scenePath)}'",
                        "Clear '_encryptionKey' in GameCoreRoot Inspector for Release builds so it resolves securely from GameCoreSecurityKeyVault instead of leaking into level0.",
                        scenePath);
                }
            }
        }
    }
}
#endif
