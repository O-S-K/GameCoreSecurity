#if UNITY_EDITOR
using System;
using System.Collections.Generic;
using System.IO;
using UnityEditor.AddressableAssets.Build;
using UnityEditor.AddressableAssets.Build.DataBuilders;
using UnityEditor.AddressableAssets.Settings;
using UnityEditor.AddressableAssets.Settings.GroupSchemas;
using UnityEngine;

namespace GameCore.Security.Editor
{
    /// <summary>
    /// Drop-in Addressables Build Script that automatically encrypts ONLY the generated .bundle files
    /// belonging to groups configured with EncryptedAssetBundleProvider (defeats AssetRipper & AssetStudio
    /// without breaking unencrypted groups that share the same output directory!).
    /// Automatically created and activated by GameCore -> Security -> Setup & Build Wizard (1-Click).
    /// </summary>
    [CreateAssetMenu(fileName = "EncryptedBuildScriptPacked.asset", menuName = "GameCore/Security/Encrypted Addressables Build Script")]
    public sealed class EncryptedBuildScriptPackedMode : BuildScriptPackedMode
    {
        public override string Name => "GameCore Encrypted Build Script";

        protected override TResult DoBuild<TResult>(AddressablesDataBuilderInput builderInput, AddressableAssetsBuildContext aaContext)
        {
            var result = base.DoBuild<TResult>(builderInput, aaContext);
            if (result == null || !string.IsNullOrEmpty(result.Error))
                return result;

            var cfg = GameCoreSecurityConfigSO.LoadActive();
            if (cfg == null || !cfg.EnableBundleEncryption)
            {
                Debug.Log("[GameCore.Security] Bundle encryption disabled or GameCoreSecurityConfig not found; skipping post-build encryption.");
                return result;
            }

            string masterKey = GameCoreSecurityConfigSO.ResolveActiveBundleKey();
            if (string.IsNullOrEmpty(masterKey))
            {
                Debug.LogError("[GameCore.Security] Compiled Key Vault is missing! Run GameCore -> Security -> 1-Click Setup All to generate GameCoreSecurityKeyVault.cs.");
                return result;
            }

            EncryptBuiltBundles(aaContext, masterKey);
            return result;
        }

        private static void EncryptBuiltBundles(AddressableAssetsBuildContext aaContext, string masterKey)
        {
            var settings = aaContext != null ? aaContext.Settings : null;
            if (settings == null) return;

            string encryptedProviderFullName = typeof(EncryptedAssetBundleProvider).FullName;

            // 1. Collect exact bundle file names emitted by EncryptedAssetBundleProvider from build catalog locations
            var exactBundleFileNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (aaContext.locations != null)
            {
                for (int i = 0; i < aaContext.locations.Count; i++)
                {
                    var loc = aaContext.locations[i];
                    if (loc == null || string.IsNullOrEmpty(loc.Provider) || string.IsNullOrEmpty(loc.InternalId))
                        continue;

                    if (string.Equals(loc.Provider, encryptedProviderFullName, StringComparison.Ordinal) ||
                        loc.Provider.EndsWith(".EncryptedAssetBundleProvider", StringComparison.Ordinal))
                    {
                        string fileName = Path.GetFileName(loc.InternalId);
                        if (!string.IsNullOrEmpty(fileName) && fileName.EndsWith(".bundle", StringComparison.OrdinalIgnoreCase))
                            exactBundleFileNames.Add(fileName);
                    }
                }
            }

            // 2. Collect output directories & fallback normalized group prefixes for encrypted groups
            var targetDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var encryptedGroupPrefixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < settings.groups.Count; i++)
            {
                var group = settings.groups[i];
                if (group == null) continue;
                var schema = group.GetSchema<BundledAssetGroupSchema>();
                if (schema == null) continue;

                if (schema.AssetBundleProviderType.Value == typeof(EncryptedAssetBundleProvider))
                {
                    string buildPath = schema.BuildPath.GetValue(settings);
                    if (!string.IsNullOrEmpty(buildPath) && Directory.Exists(buildPath))
                        targetDirs.Add(Path.GetFullPath(buildPath));

                    string prefix = group.Name.Replace(" ", string.Empty).Replace("-", string.Empty).ToLowerInvariant();
                    if (!string.IsNullOrEmpty(prefix))
                        encryptedGroupPrefixes.Add(prefix);
                }
            }

            // 3. Encrypt ONLY matching bundles (leaves non-encrypted groups in the same folder untouched!)
            int encryptedCount = 0;
            int skippedCount = 0;
            bool useExactMatches = exactBundleFileNames.Count > 0;

            foreach (var dir in targetDirs)
            {
                var bundleFiles = Directory.GetFiles(dir, "*.bundle", SearchOption.AllDirectories);
                for (int i = 0; i < bundleFiles.Length; i++)
                {
                    string filePath = bundleFiles[i];
                    string fileName = Path.GetFileName(filePath);

                    bool belongsToEncryptedGroup = useExactMatches
                        ? exactBundleFileNames.Contains(fileName)
                        : MatchesAnyPrefix(fileName, encryptedGroupPrefixes);

                    if (!belongsToEncryptedGroup)
                    {
                        skippedCount++;
                        continue;
                    }

                    if (EncryptedBundleCrypto.EncryptFileInPlace(filePath, masterKey))
                        encryptedCount++;
                }
            }

            Debug.Log($"[GameCore.Security] Encrypted {encryptedCount} Addressables .bundle file(s) (skipped {skippedCount} non-encrypted group bundle(s)) across {targetDirs.Count} output directory(ies).");
        }

        private static bool MatchesAnyPrefix(string fileName, HashSet<string> prefixes)
        {
            if (string.IsNullOrEmpty(fileName)) return false;
            string lower = fileName.ToLowerInvariant();
            foreach (var prefix in prefixes)
            {
                if (lower.StartsWith(prefix, StringComparison.Ordinal))
                    return true;
            }
            return false;
        }
    }
}
#endif
