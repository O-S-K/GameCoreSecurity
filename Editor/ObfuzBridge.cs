#if UNITY_EDITOR
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using UnityEditor;
using UnityEditor.PackageManager;
using UnityEngine;

namespace GameCore.Security.Editor
{
    /// <summary>
    /// Zero-hard-dependency bridge to Obfuz (com.code-philosophy.obfuz) via reflection.
    /// Allows GameCoreSecurity to compile cleanly even if Obfuz is not installed yet,
    /// and provides 1-click Obfuz installation, configuration, VM/secret generation,
    /// Dev/Release toggling, and automatic symbol-mapping backup.
    /// </summary>
    public static class ObfuzBridge
    {
        public const string ObfuzPackageGitUrl = "https://github.com/focus-creative-games/obfuz.git";
        public const string BootstrapScriptPath = "Assets/Obfuz/ObfuzBootstrap.cs";
        public const string GeneratedVmPath = "Assets/Obfuz/GeneratedEncryptionVirtualMachine.cs";
        public const string StaticSecretPath = "Assets/Resources/Obfuz/defaultStaticSecretKey.bytes";
        public const string SymbolMappingPath = "Assets/Obfuz/SymbolObfus/symbol-mapping.xml";
        public const string DebugSymbolMappingPath = "Assets/Obfuz/SymbolObfus/symbol-mapping-debug.xml";
        public const string DefaultReleaseSymbolsRoot = "ReleaseSymbols";

        private static Type FindType(string fullName)
        {
            var assemblies = AppDomain.CurrentDomain.GetAssemblies();
            for (int i = 0; i < assemblies.Length; i++)
            {
                var t = assemblies[i].GetType(fullName, throwOnError: false);
                if (t != null) return t;
            }
            return null;
        }

        public static bool IsObfuzInstalled => FindType("Obfuz.Settings.ObfuzSettings") != null;

        public static bool HasGeneratedVm => File.Exists(GeneratedVmPath);

        public static bool HasSecretKeyFile => File.Exists(StaticSecretPath);

        public static bool HasBootstrapScript => File.Exists(BootstrapScriptPath);

        public static void InstallObfuzPackage()
        {
            if (IsObfuzInstalled)
            {
                Debug.Log("[GameCore.Security] Obfuz is already installed.");
                return;
            }

            Debug.Log($"[GameCore.Security] Installing Obfuz UPM package from '{ObfuzPackageGitUrl}'...");
            Client.Add(ObfuzPackageGitUrl);
        }

        public static bool IsObfuzEnabled
        {
            get
            {
                var settings = GetSettingsInstance();
                if (settings == null) return false;
                var bp = GetMemberValue(settings, "buildPipelineSettings");
                if (bp == null) return false;
                var val = GetMemberValue(bp, "enable");
                return val is bool b && b;
            }
        }

        public static bool SetObfuzEnabled(bool enabled)
        {
            var settingsType = FindType("Obfuz.Settings.ObfuzSettings");
            var settings = GetSettingsInstance();
            if (settingsType == null || settings == null) return false;

            var bp = GetMemberValue(settings, "buildPipelineSettings");
            if (bp == null) return false;

            SetMemberValue(bp, "enable", enabled);
            SaveSettings(settingsType);
            Debug.Log($"[GameCore.Security] Obfuz build pipeline {(enabled ? "ENABLED (Release)" : "DISABLED (Dev)")}.");
            return true;
        }

        public static string[] GetAssembliesToObfuscate()
        {
            var settings = GetSettingsInstance();
            if (settings == null) return Array.Empty<string>();
            var asmSettings = GetMemberValue(settings, "assemblySettings");
            if (asmSettings == null) return Array.Empty<string>();
            var arr = GetMemberValue(asmSettings, "assembliesToObfuscate") as string[];
            return arr ?? Array.Empty<string>();
        }

        public static string[] DiscoverDefaultGameAssemblies()
        {
            var result = new SortedSet<string>(StringComparer.Ordinal)
            {
                "Assembly-CSharp",
                "GameCore.Security"
            };

            // Scan Assets/ for runtime .asmdef files (excluding Editor & Test assemblies)
            if (Directory.Exists("Assets"))
            {
                var asmdefFiles = Directory.GetFiles("Assets", "*.asmdef", SearchOption.AllDirectories);
                for (int i = 0; i < asmdefFiles.Length; i++)
                {
                    string file = asmdefFiles[i];
                    string name = Path.GetFileNameWithoutExtension(file);
                    if (string.IsNullOrEmpty(name)) continue;
                    if (name.IndexOf("Editor", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        name.IndexOf("Test", StringComparison.OrdinalIgnoreCase) >= 0)
                        continue;

                    try
                    {
                        string json = File.ReadAllText(file);
                        if (json.Contains("\"Editor\"") && !json.Contains("\"Android\"") && !json.Contains("\"StandaloneWindows64\""))
                            continue;
                    }
                    catch
                    {
                        continue;
                    }

                    result.Add(name);
                }
            }

            return result.ToArray();
        }

        /// <summary>
        /// 1-click configures ObfuzSettings, generates EncryptionVM & SecretKeyFile,
        /// and creates Assets/Obfuz/ObfuzBootstrap.cs. Preserves existing secret keys unless forceRegenerateSecrets is true.
        /// </summary>
        public static bool ConfigureAndGenerateAll(string[] assembliesToObfuscate = null, bool forceRegenerateSecrets = false)
        {
            var settingsType = FindType("Obfuz.Settings.ObfuzSettings");
            var menuType = FindType("Obfuz.Unity.ObfuzMenu");
            if (settingsType == null || menuType == null)
            {
                Debug.LogWarning("[GameCore.Security] Obfuz is not installed. Click '1-Click Install Obfuz (UPM)' first.");
                return false;
            }

            var settings = GetSettingsInstance();
            if (settings == null) return false;

            // 1. Enable pipeline
            var bp = GetMemberValue(settings, "buildPipelineSettings");
            if (bp != null) SetMemberValue(bp, "enable", true);

            // 2. Assemblies to obfuscate
            var asmSettings = GetMemberValue(settings, "assemblySettings");
            if (asmSettings != null)
            {
                string[] targets = assembliesToObfuscate != null && assembliesToObfuscate.Length > 0
                    ? assembliesToObfuscate
                    : DiscoverDefaultGameAssemblies();

                SetMemberValue(asmSettings, "assembliesToObfuscate", targets);
                SetMemberValue(asmSettings, "obfuscateObfuzRuntime", true);
            }

            // 3. Ensure strong unique keys (never overwrite existing custom keys unless forced!)
            var vmSettings = GetMemberValue(settings, "encryptionVMSettings");
            if (vmSettings != null)
            {
                string currentVmKey = GetMemberValue(vmSettings, "codeGenerationSecretKey") as string;
                if (forceRegenerateSecrets || string.IsNullOrWhiteSpace(currentVmKey) || currentVmKey.Contains("Code Philosophy"))
                {
                    SetMemberValue(vmSettings, "codeGenerationSecretKey", GenerateRandomKey("VM"));
                }
            }

            var secretSettings = GetMemberValue(settings, "secretSettings");
            if (secretSettings != null)
            {
                string currentStaticKey = GetMemberValue(secretSettings, "defaultStaticSecretKey") as string;
                if (forceRegenerateSecrets || string.IsNullOrWhiteSpace(currentStaticKey) || currentStaticKey.Contains("Code Philosophy"))
                {
                    SetMemberValue(secretSettings, "defaultStaticSecretKey", GenerateRandomKey("STATIC"));
                }
            }

            // 4. Enable reflection compatibility detection for Unity/JSON safety
            var symSettings = GetMemberValue(settings, "symbolObfusSettings");
            if (symSettings != null)
            {
                SetMemberValue(symSettings, "detectReflectionCompatibility", true);
            }

            SaveSettings(settingsType);

            // 5. Generate EncryptionVM & SecretKeyFile
            if (forceRegenerateSecrets || !HasGeneratedVm)
                InvokeStatic(menuType, "GenerateEncryptionVM");

            if (forceRegenerateSecrets || !HasSecretKeyFile)
                InvokeStatic(menuType, "SaveSecretFile");

            // 6. Generate ObfuzBootstrap.cs
            EnsureObfuzBootstrapScript();

            AssetDatabase.SaveAssets();
            AssetDatabase.Refresh();
            Debug.Log("[GameCore.Security] Obfuz 1-Click setup complete (ObfuzSettings + EncryptionVM + SecretKeyFile + ObfuzBootstrap.cs).");
            return true;
        }

        public static void EnsureObfuzBootstrapScript()
        {
            string dir = Path.GetDirectoryName(BootstrapScriptPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);

            const string code = @"// Auto-generated by GameCore Security (1-Click Obfuz Setup).
// Initializes the Obfuz Encryption VM immediately after assemblies load so obfuscated constants & methods work at runtime.
using Obfuz;
using Obfuz.EncryptionVM;
using UnityEngine;
using UnityEngine.Scripting;

[Preserve]
[ObfuzIgnore(ObfuzScope.All)]
internal static class ObfuzBootstrap
{
    [Preserve]
    [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.AfterAssembliesLoaded)]
    private static void SetUpStaticSecretKey()
    {
        var keyAsset = Resources.Load<TextAsset>(""Obfuz/defaultStaticSecretKey"");
        if (keyAsset != null)
        {
            EncryptionService<DefaultStaticEncryptionScope>.Encryptor =
                new GeneratedEncryptionVirtualMachine(keyAsset.bytes);
        }
    }
}
";
            if (!File.Exists(BootstrapScriptPath) || File.ReadAllText(BootstrapScriptPath) != code)
                File.WriteAllText(BootstrapScriptPath, code, new UTF8Encoding(false));
        }

        public static string[] GetSymbolRuleFiles()
        {
            var settings = GetSettingsInstance();
            if (settings == null) return Array.Empty<string>();
            var symSettings = GetMemberValue(settings, "symbolObfusSettings");
            if (symSettings == null) return Array.Empty<string>();
            var arr = GetMemberValue(symSettings, "ruleFiles") as string[];
            return arr ?? Array.Empty<string>();
        }

        /// <summary>
        /// Registers a GameCore Obfuz symbol-rename exclusion XML file inside ObfuzSettings.symbolObfusSettings.ruleFiles
        /// (preventing Obfuz from renaming Addressables providers, ObfuzBootstrap, KeyVault, or SaveData DTOs!).
        /// </summary>
        public static bool RegisterSymbolRuleFile(string ruleFilePath)
        {
            var settingsType = FindType("Obfuz.Settings.ObfuzSettings");
            var settings = GetSettingsInstance();
            if (settingsType == null || settings == null || string.IsNullOrWhiteSpace(ruleFilePath))
                return false;

            var symSettings = GetMemberValue(settings, "symbolObfusSettings");
            if (symSettings == null) return false;

            string normalized = ruleFilePath.Replace('\\', '/');
            var existing = GetMemberValue(symSettings, "ruleFiles") as string[] ?? Array.Empty<string>();
            var list = new List<string>(existing.Length + 1);
            bool found = false;
            for (int i = 0; i < existing.Length; i++)
            {
                if (string.IsNullOrWhiteSpace(existing[i])) continue;
                string item = existing[i].Replace('\\', '/');
                if (string.Equals(item, normalized, StringComparison.OrdinalIgnoreCase))
                    found = true;
                list.Add(item);
            }
            if (!found) list.Add(normalized);

            SetMemberValue(symSettings, "ruleFiles", list.ToArray());
            SetMemberValue(symSettings, "detectReflectionCompatibility", true);
            SaveSettings(settingsType);
            return true;
        }

        /// <summary>
        /// Archives Obfuz symbol-mapping.xml under ReleaseSymbols/v{version}_{timestamp}/
        /// so Crashlytics / Google Play Console stacktraces can always be de-obfuscated later.
        /// </summary>
        public static string BackupSymbolMapping(string versionTag = null, string archiveRoot = DefaultReleaseSymbolsRoot)
        {
            bool hasMain = File.Exists(SymbolMappingPath);
            bool hasDebug = File.Exists(DebugSymbolMappingPath);
            if (!hasMain && !hasDebug)
            {
                Debug.LogWarning($"[GameCore.Security] No Obfuz symbol mapping found at '{SymbolMappingPath}' to back up.");
                return null;
            }

            string ver = string.IsNullOrWhiteSpace(versionTag) ? Application.version : versionTag;
            string safeVer = SanitizeFileName(ver);
            string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
            string targetDir = Path.GetFullPath(Path.Combine(archiveRoot, $"v{safeVer}_{stamp}"));
            Directory.CreateDirectory(targetDir);

            if (hasMain)
                File.Copy(SymbolMappingPath, Path.Combine(targetDir, "symbol-mapping.xml"), overwrite: true);
            if (hasDebug)
                File.Copy(DebugSymbolMappingPath, Path.Combine(targetDir, "symbol-mapping-debug.xml"), overwrite: true);

            // Write a small metadata note so the team knows which build produced this mapping
            string info = $"Product: {Application.productName}\nIdentifier: {Application.identifier}\nVersion: {ver}\nTarget: {EditorUserBuildSettings.activeBuildTarget}\nBuiltAt: {DateTime.Now:yyyy-MM-dd HH:mm:ss}\n";
            File.WriteAllText(Path.Combine(targetDir, "build-info.txt"), info, new UTF8Encoding(false));

            Debug.Log($"[GameCore.Security] Backed up Obfuz symbol-mapping.xml to '{targetDir}'.");
            return targetDir;
        }

        private static object GetSettingsInstance()
        {
            var settingsType = FindType("Obfuz.Settings.ObfuzSettings");
            if (settingsType == null) return null;
            var prop = settingsType.GetProperty("Instance", BindingFlags.Public | BindingFlags.Static);
            return prop != null ? prop.GetValue(null) : null;
        }

        private static void SaveSettings(Type settingsType)
        {
            InvokeStatic(settingsType, "Save");
        }

        private static void InvokeStatic(Type type, string methodName)
        {
            var method = type.GetMethod(methodName, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static, null, Type.EmptyTypes, null);
            if (method == null)
                throw new MissingMethodException(type.FullName, methodName);
            method.Invoke(null, null);
        }

        private static object GetMemberValue(object target, string name)
        {
            var type = target.GetType();
            var field = type.GetField(name, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
            if (field != null) return field.GetValue(target);
            var prop = type.GetProperty(name, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
            return prop != null ? prop.GetValue(target) : null;
        }

        private static void SetMemberValue(object target, string name, object value)
        {
            var type = target.GetType();
            var field = type.GetField(name, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
            if (field != null)
            {
                field.SetValue(target, value);
                return;
            }
            var prop = type.GetProperty(name, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
            if (prop != null && prop.CanWrite)
                prop.SetValue(target, value);
        }

        private static string GenerateRandomKey(string prefix)
        {
            var bytes = new byte[18];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(bytes);
            return $"{prefix}_{Convert.ToBase64String(bytes)}";
        }

        private static string SanitizeFileName(string input)
        {
            if (string.IsNullOrEmpty(input)) return "0.0.0";
            var invalid = Path.GetInvalidFileNameChars();
            var sb = new StringBuilder(input.Length);
            for (int i = 0; i < input.Length; i++)
                sb.Append(invalid.Contains(input[i]) ? '_' : input[i]);
            return sb.ToString();
        }
    }
}
#endif
