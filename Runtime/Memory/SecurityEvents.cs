using System;
using UnityEngine;

namespace GameCore.Security
{
    public enum SecurityViolationType : byte
    {
        MemoryTampered = 0,
        PackageNameMismatch = 1,
        BundleIntegrityFailed = 2
    }

    public readonly struct SecurityViolationInfo
    {
        public readonly SecurityViolationType Type;
        public readonly string Detail;

        public SecurityViolationInfo(SecurityViolationType type, string detail)
        {
            Type = type;
            Detail = detail;
        }
    }

    /// <summary>
    /// Global domain-reload-safe security violation notification hook.
    /// Subscribe in your game bootstrapper to trigger silent anti-cheat reactions (disable rewards, flag telemetry, etc.).
    /// </summary>
    public static class SecurityEvents
    {
        public static event Action<SecurityViolationInfo> OnViolationDetected;

        internal static void Raise(SecurityViolationType type, string detail)
        {
            var cfg = GameCoreSecurityConfigSO.LoadActive();
            if (type == SecurityViolationType.MemoryTampered && cfg != null && !cfg.EnableMemoryTamperCallbacks)
                return;

            OnViolationDetected?.Invoke(new SecurityViolationInfo(type, detail));
        }

        [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.SubsystemRegistration)]
        private static void ResetStaticState() => OnViolationDetected = null;
    }
}
