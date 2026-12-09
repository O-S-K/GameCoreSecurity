using System;
using UnityEngine;

namespace GameCore.Security
{
    /// <summary>
    /// Central ScriptableObject configuration for com.gamecore.security.
    /// Store at Assets/Resources/GameCoreSecurityConfig.asset (auto-created by GameCore -> Security -> Setup & Build Wizard).
    /// SECURITY: Does NOT store plaintext Bundle Key or ExpectedPackageName in Resources!
    /// Both secrets are compiled directly into native IL2CPP code via Assets/Generated/GameCoreSecurityKeyVault.cs
    /// and further obfuscated by Obfuz.
    /// </summary>
    [CreateAssetMenu(fileName = "GameCoreSecurityConfig", menuName = "GameCore/Security/Security Config")]
    public sealed class GameCoreSecurityConfigSO : ScriptableObject
    {
        public const string DefaultResourcePath = "GameCoreSecurityConfig";

        [Header("1. Addressables Bundle Encryption (Anti-AssetRipper)")]
        [Tooltip("Master key is stored inside compiled C# (Assets/Generated/GameCoreSecurityKeyVault.cs), never plaintext in Resources!")]
        public bool EnableBundleEncryption = true;

        [Header("2. App Package Integrity Guard (Anti-Clone / Re-package)")]
        [Tooltip("Optional fallback only. Production builds store ExpectedPackageName XOR-compiled inside GameCoreSecurityKeyVault.cs (never plaintext in Resources!).")]
        public string ExpectedPackageName = "";
        public bool EnforcePackageGuard = true;
        [Tooltip("Delay in seconds before invoking tamper callback so cloners cannot easily locate the check.")]
        [Min(0f)] public float SilentTamperDelaySeconds = 45f;

        [Header("3. Memory Anti-Cheat (ProtectedInt / Float / Long)")]
        public bool EnableMemoryTamperCallbacks = true;

        private static GameCoreSecurityConfigSO s_Cached;
        private static Func<string> s_CompiledKeyProvider;
        private static Func<string> s_CompiledPackageNameProvider;

        public bool HasCustomKey => HasCompiledKey;
        public static bool HasCompiledKey => !string.IsNullOrEmpty(ResolveActiveBundleKey());
        public static bool HasCompiledPackageName => !string.IsNullOrEmpty(ResolveCompiledPackageName());

        public static void RegisterCompiledKeyProvider(Func<string> keyProvider)
        {
            s_CompiledKeyProvider = keyProvider;
        }

        public static void RegisterCompiledPackageNameProvider(Func<string> packageNameProvider)
        {
            s_CompiledPackageNameProvider = packageNameProvider;
        }

        public static string ResolveActiveBundleKey()
        {
            return s_CompiledKeyProvider != null ? s_CompiledKeyProvider() : null;
        }

        public static string ResolveCompiledPackageName()
        {
            return s_CompiledPackageNameProvider != null ? s_CompiledPackageNameProvider() : null;
        }

        /// <summary>
        /// Resolves expected package name: prefers explicit test override if non-empty,
        /// otherwise reads the XOR-compiled vault (tamper-proof against UABE/Resources edits).
        /// </summary>
        public static string ResolveExpectedPackageName(GameCoreSecurityConfigSO explicitConfig = null)
        {
            if (explicitConfig != null && !string.IsNullOrWhiteSpace(explicitConfig.ExpectedPackageName))
                return explicitConfig.ExpectedPackageName.Trim();

            string compiled = ResolveCompiledPackageName();
            if (!string.IsNullOrWhiteSpace(compiled))
                return compiled.Trim();

            var active = explicitConfig != null ? explicitConfig : LoadActive();
            return active != null && !string.IsNullOrWhiteSpace(active.ExpectedPackageName)
                ? active.ExpectedPackageName.Trim()
                : null;
        }

        public static GameCoreSecurityConfigSO LoadActive()
        {
            if (s_Cached != null) return s_Cached;
            s_Cached = Resources.Load<GameCoreSecurityConfigSO>(DefaultResourcePath);
            return s_Cached;
        }

        public static void SetRuntimeConfig(GameCoreSecurityConfigSO config) => s_Cached = config;

        [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.SubsystemRegistration)]
        private static void ResetStaticState()
        {
            s_Cached = null;
        }
    }
}
