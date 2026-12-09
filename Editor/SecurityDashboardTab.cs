#if UNITY_EDITOR
using System;
using GameCore.Editor.Dashboard;
using UnityEditor;
using UnityEngine;

namespace GameCore.Security.Editor
{
    /// <summary>
    /// Auto-registered Security & Obfuz tab inside the unified GameCore Studio Hub.
    /// Surfaces live Pre-Build Security Audit status and 1-click access to the Security Wizard.
    /// </summary>
    public sealed class SecurityDashboardTab : IGameCoreDashboardTab
    {
        private SecurityAuditReport _lastReport;

        public string Id => "security.overview";
        public string Title => "Security & Obfuz";
        public GameCoreDashboardCategory Category => GameCoreDashboardCategory.Security;
        public int Order => 0;

        public string BadgeText
        {
            get
            {
                if (_lastReport == null) return ObfuzBridge.IsObfuzEnabled ? "OBFUZ ON" : "DEV";
                if (_lastReport.ErrorCount > 0) return $"{_lastReport.ErrorCount} ERR";
                if (_lastReport.WarningCount > 0) return $"{_lastReport.WarningCount} WARN";
                return "OK";
            }
        }

        public void OnEnable()
        {
            RunAuditSafe();
        }

        public void OnDisable() { }
        public void OnInspectorUpdate() { }

        private void RunAuditSafe()
        {
            try { _lastReport = SecurityPreBuildAuditor.RunAudit(forReleaseBuild: true); }
            catch { _lastReport = null; }
        }

        public void OnGUI()
        {
            GameCoreDashboardStyles.BeginCard(
                "Security Status & 1-Click Wizard",
                "Anti-tamper RAM protection, Encrypted Addressables (GCSB), and Obfuz IL2CPP hardening.");

            EditorGUILayout.BeginHorizontal();
            EditorGUILayout.LabelField("Obfuz Installed", ObfuzBridge.IsObfuzInstalled ? "Yes" : "No");
            EditorGUILayout.LabelField("Obfuz Enabled", ObfuzBridge.IsObfuzEnabled ? "ON (Release)" : "OFF (Fast Dev)");
            EditorGUILayout.EndHorizontal();

            EditorGUILayout.BeginHorizontal();
            EditorGUILayout.LabelField("VM Generated", ObfuzBridge.HasGeneratedVm ? "Ready" : "Missing");
            EditorGUILayout.LabelField("Bootstrap Script", ObfuzBridge.HasBootstrapScript ? "Ready" : "Missing");
            EditorGUILayout.EndHorizontal();

            EditorGUILayout.Space(6f);
            EditorGUILayout.BeginHorizontal();
            if (GUILayout.Button("Open Full Security Wizard", GUILayout.Height(28f)))
                GameCoreSecurityWindow.Open();
            if (GUILayout.Button("Run Release Audit", GUILayout.Height(28f)))
                RunAuditSafe();
            if (GUILayout.Button("Auto-Fix Safe Issues", GUILayout.Height(28f)))
            {
                SecurityPreBuildAuditor.AutoFixSafeIssues();
                RunAuditSafe();
            }
            EditorGUILayout.EndHorizontal();

            GameCoreDashboardStyles.EndCard();

            GameCoreDashboardStyles.BeginCard(
                "Live Release Security Audit",
                "Checks Obfuz bootstrap, symbol rules, link.xml, reflection traps, and plaintext key leaks.");

            if (_lastReport == null)
            {
                EditorGUILayout.HelpBox("Click 'Run Release Audit' to inspect security readiness.", MessageType.Info);
            }
            else
            {
                EditorGUILayout.BeginHorizontal();
                GameCoreDashboardStyles.DrawStatusPill($"Errors: {_lastReport.ErrorCount}",
                    _lastReport.ErrorCount > 0 ? new Color(0.75f, 0.22f, 0.22f) : new Color(0.18f, 0.56f, 0.34f));
                GUILayout.Space(6f);
                GameCoreDashboardStyles.DrawStatusPill($"Warnings: {_lastReport.WarningCount}",
                    _lastReport.WarningCount > 0 ? new Color(0.76f, 0.50f, 0.12f) : new Color(0.24f, 0.42f, 0.56f));
                GUILayout.FlexibleSpace();
                EditorGUILayout.EndHorizontal();

                EditorGUILayout.Space(6f);

                for (int i = 0; i < _lastReport.Findings.Count; i++)
                {
                    var f = _lastReport.Findings[i];
                    var msgType = f.Severity == SecurityAuditSeverity.Error
                        ? MessageType.Error
                        : (f.Severity == SecurityAuditSeverity.Warning ? MessageType.Warning : MessageType.Info);

                    if (f.Severity == SecurityAuditSeverity.Pass)
                    {
                        EditorGUILayout.LabelField($"[PASS] {f.Title}", GameCoreDashboardStyles.MutedLabel);
                    }
                    else
                    {
                        EditorGUILayout.HelpBox($"[{f.Code}] {f.Title}\n{f.Detail}", msgType);
                    }
                }
            }

            GameCoreDashboardStyles.EndCard();
        }
    }
}
#endif
