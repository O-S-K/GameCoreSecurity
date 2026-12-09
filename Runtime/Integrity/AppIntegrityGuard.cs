using System;
using System.Threading;
using Cysharp.Threading.Tasks;
using UnityEngine;

namespace GameCore.Security
{
    /// <summary>
    /// Lightweight Anti-Clone Package Name Integrity Guard.
    /// Verifies Application.identifier against the XOR-compiled ExpectedPackageName in GameCoreSecurityKeyVault
    /// (tamper-proof against editing Resources/GameCoreSecurityConfig.asset with UABE/AssetStudio!),
    /// optionally delaying tamper notification so cloners/modders cannot easily trace the check.
    /// </summary>
    public static class AppIntegrityGuard
    {
        public static bool IsPackageValid(GameCoreSecurityConfigSO config = null)
        {
            var cfg = config != null ? config : GameCoreSecurityConfigSO.LoadActive();
            if (cfg != null && !cfg.EnforcePackageGuard)
                return true;

            string expected = GameCoreSecurityConfigSO.ResolveExpectedPackageName(config);
            if (string.IsNullOrWhiteSpace(expected))
                return true;

            return string.Equals(Application.identifier, expected, StringComparison.Ordinal);
        }

        /// <summary>
        /// Runs package integrity check on device builds (skipped in Unity Editor).
        /// If cloned under a different package name, waits SilentTamperDelaySeconds before invoking onTampered / SecurityEvents.
        /// </summary>
        public static void VerifyPackageOnBoot(Action onTampered = null, GameCoreSecurityConfigSO config = null, CancellationToken ct = default)
        {
#if !UNITY_EDITOR
            var cfg = config != null ? config : GameCoreSecurityConfigSO.LoadActive();
            if (cfg != null && !cfg.EnforcePackageGuard)
                return;

            string expected = GameCoreSecurityConfigSO.ResolveExpectedPackageName(config);
            if (string.IsNullOrWhiteSpace(expected))
                return;

            if (!string.Equals(Application.identifier, expected, StringComparison.Ordinal))
                TriggerSilentViolationAsync(cfg, expected, onTampered, ct).Forget();
#endif
        }

        private static async UniTaskVoid TriggerSilentViolationAsync(GameCoreSecurityConfigSO cfg, string expectedPackage, Action onTampered, CancellationToken ct)
        {
            try
            {
                float delay = cfg != null ? Mathf.Max(0f, cfg.SilentTamperDelaySeconds) : 45f;
                if (delay > 0f)
                {
                    float jitter = UnityEngine.Random.Range(0f, Mathf.Min(15f, delay * 0.25f));
                    await UniTask.Delay(TimeSpan.FromSeconds(delay + jitter), DelayType.UnscaledDeltaTime, cancellationToken: ct);
                }

                string detail = $"Expected package '{expectedPackage}', running as '{Application.identifier}'.";
                SecurityEvents.Raise(SecurityViolationType.PackageNameMismatch, detail);
                onTampered?.Invoke();
            }
            catch (OperationCanceledException) { }
        }
    }
}
