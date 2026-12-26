using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using GameCore.Security.Editor;
using NUnit.Framework;
using UnityEditor;
using UnityEngine;

namespace GameCore.Security.Tests
{
    public sealed class GameCoreSecurityTests
    {
        [Test]
        public void ReadSaveKey_PrefersTheSaveKey_FallsBackToTheOldSharedKey_AndRejectsABrokenVault()
        {
            const string oldVault = "byte[] _keyMask = { 0x01, 0x02 }; byte[] _keyData = { 0x40, 0x40 };"; // "AB"
            const string newVault = oldVault + " byte[] _saveMask = { 0x00, 0x00 }; byte[] _saveData = { 0x43, 0x44 };"; // "CD"

            Assert.AreEqual("AB", GameCoreSecurityWindow.ReadSaveKey(oldVault));
            Assert.AreEqual("CD", GameCoreSecurityWindow.ReadSaveKey(newVault));
            Assert.Throws<InvalidOperationException>(() => GameCoreSecurityWindow.ReadSaveKey("// merge conflict"));
        }

        [Test]
        public void ProtectedTypes_ArithmeticAndTamperDetection_WorkCleanly()
        {
            ProtectedInt gold = 500;
            gold += 250;
            gold -= 100;
            Assert.AreEqual(650, (int)gold);
            gold.RandomizeKey();
            Assert.AreEqual(650, (int)gold);

            ProtectedFloat hp = 100.5f;
            hp = hp - 25.25f;
            Assert.AreEqual(75.25f, (float)hp, 0.001f);

            ProtectedLong score = 10_000_000_000L;
            score += 500L;
            Assert.AreEqual(10_000_000_500L, (long)score);

            // Simulate GameGuardian tampering directly with the shadow field
            int detected = 0;
            Action<SecurityViolationInfo> handler = info =>
            {
                if (info.Type == SecurityViolationType.MemoryTampered)
                    detected++;
            };
            SecurityEvents.OnViolationDetected += handler;
            try
            {
                object boxed = gold;
                typeof(ProtectedInt).GetField("_fakeValue", BindingFlags.NonPublic | BindingFlags.Instance)
                    .SetValue(boxed, 999999);
                var tampered = (ProtectedInt)boxed;

                // Reading .Value returns the true XOR-protected value AND raises tamper event
                Assert.AreEqual(650, tampered.Value);
                Assert.AreEqual(1, detected);
            }
            finally
            {
                SecurityEvents.OnViolationDetected -= handler;
            }
        }

        [Test]
        public void EncryptedBundleCrypto_DestroysUnityFsMagic_AndRoundTripsWithRandomSeekStream()
        {
            const string key = "TestMasterKey_32Bytes_StrongSecret!!";

            // Build a 20 KB synthetic bundle starting with standard UnityFS header (spans multiple 4096B keystream blocks)
            var plain = new byte[20 * 1024 + 137];
            byte[] unityFs = Encoding.ASCII.GetBytes("UnityFS\0");
            Buffer.BlockCopy(unityFs, 0, plain, 0, unityFs.Length);
            for (int i = unityFs.Length; i < plain.Length; i++)
                plain[i] = (byte)((i * 73 + 19) & 0xFF);

            byte[] encrypted = EncryptedBundleCrypto.EncryptBytes(plain, key);
            Assert.IsTrue(EncryptedBundleCrypto.IsEncryptedHeader(encrypted));
            Assert.AreEqual(plain.Length + EncryptedBundleCrypto.HeaderLength, encrypted.Length);

            // Verify "UnityFS" magic is destroyed so AssetRipper cannot recognize it
            string encryptedAscii = Encoding.ASCII.GetString(encrypted, 0, 64);
            Assert.IsFalse(encryptedAscii.Contains("UnityFS"));

            // Idempotent check (re-encrypting doesn't double wrap)
            Assert.AreSame(encrypted, EncryptedBundleCrypto.EncryptBytes(encrypted, key));

            // Full DecryptBytes round-trip
            byte[] decrypted = EncryptedBundleCrypto.DecryptBytes(encrypted, key);
            Assert.AreEqual(plain, decrypted);

            // Seekable EncryptedBundleStream test (sequential + random seeks across 4096B boundaries)
            using (var ms = new MemoryStream(encrypted, writable: false))
            using (var stream = new EncryptedBundleStream(ms, key))
            {
                Assert.IsTrue(stream.IsEncrypted);
                Assert.AreEqual(plain.Length, stream.Length);

                // Read first 8 bytes -> "UnityFS\0"
                var head = new byte[8];
                Assert.AreEqual(8, stream.Read(head, 0, 8));
                Assert.AreEqual("UnityFS\0", Encoding.ASCII.GetString(head));

                // Random seek into middle across 4096B boundary
                int seekPos = 12345;
                stream.Seek(seekPos, SeekOrigin.Begin);
                var slice = new byte[512];
                Assert.AreEqual(512, stream.Read(slice, 0, 512));
                for (int i = 0; i < 512; i++)
                    Assert.AreEqual(plain[seekPos + i], slice[i]);

                // Seek from End
                stream.Seek(-32, SeekOrigin.End);
                var tail = new byte[32];
                Assert.AreEqual(32, stream.Read(tail, 0, 32));
                for (int i = 0; i < 32; i++)
                    Assert.AreEqual(plain[plain.Length - 32 + i], tail[i]);
            }

            // Transparent passthrough for unencrypted UnityFS stream
            using (var plainMs = new MemoryStream(plain, writable: false))
            using (var passStream = new EncryptedBundleStream(plainMs, key))
            {
                Assert.IsFalse(passStream.IsEncrypted);
                Assert.AreEqual(plain.Length, passStream.Length);
                var head = new byte[8];
                Assert.AreEqual(8, passStream.Read(head, 0, 8));
                Assert.AreEqual("UnityFS\0", Encoding.ASCII.GetString(head));
            }
        }

        [Test]
        public void AppIntegrityGuard_ValidatesExpectedPackageName()
        {
            var cfg = ScriptableObject.CreateInstance<GameCoreSecurityConfigSO>();
            try
            {
                cfg.EnforcePackageGuard = true;
                cfg.ExpectedPackageName = Application.identifier;
                Assert.IsTrue(AppIntegrityGuard.IsPackageValid(cfg));

                cfg.ExpectedPackageName = "com.fake.cloner.app";
                Assert.IsFalse(AppIntegrityGuard.IsPackageValid(cfg));

                // Also verify Compiled Package Vault works when plaintext config is empty!
                cfg.ExpectedPackageName = string.Empty;
                string prevCompiled = GameCoreSecurityConfigSO.ResolveCompiledPackageName();
                try
                {
                    GameCoreSecurityConfigSO.RegisterCompiledPackageNameProvider(() => Application.identifier);
                    Assert.IsTrue(AppIntegrityGuard.IsPackageValid(cfg));

                    GameCoreSecurityConfigSO.RegisterCompiledPackageNameProvider(() => "com.other.cloned.app");
                    Assert.IsFalse(AppIntegrityGuard.IsPackageValid(cfg));
                }
                finally
                {
                    GameCoreSecurityConfigSO.RegisterCompiledPackageNameProvider(
                        string.IsNullOrEmpty(prevCompiled) ? null : () => prevCompiled);
                }
            }
            finally
            {
                UnityEngine.Object.DestroyImmediate(cfg);
            }
        }

        [Test]
        public void EncryptedBundleCache_CommitsStreamsAndClearsEncryptedFiles()
        {
            string tempRoot = Path.Combine(Path.GetTempPath(), $"gc_bundle_cache_test_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempRoot);
            try
            {
                const string uri = "https://cdn.example.com/aa/Android/encrypted_assets_abc123.bundle";
                const string hash = "abc123";
                const string key = "CacheTestKey_Strong_32Bytes!!";

                Assert.IsFalse(EncryptedBundleCache.TryGetCachedFile(uri, out string cachePath, hash, tempRoot));

                // Write encrypted bundle to temp file and commit atomically
                byte[] plain = Encoding.UTF8.GetBytes("UnityFS_SyntheticBundlePayload_ForCacheTest_1234567890");
                byte[] encrypted = EncryptedBundleCrypto.EncryptBytes(plain, key);

                string tmpPath = cachePath + ".tmp";
                Directory.CreateDirectory(Path.GetDirectoryName(tmpPath));
                File.WriteAllBytes(tmpPath, encrypted);

                Assert.IsTrue(EncryptedBundleCache.CommitTempFile(tmpPath, cachePath));
                Assert.IsTrue(EncryptedBundleCache.TryGetCachedFile(uri, out string resolvedPath, hash, tempRoot));
                Assert.AreEqual(cachePath, resolvedPath);
                Assert.GreaterOrEqual(EncryptedBundleCache.GetCacheSizeBytes(tempRoot), encrypted.Length);

                // Verify on-disk cached file is STILL GCSB-encrypted (AssetRipper cannot open it!)
                byte[] onDisk = File.ReadAllBytes(resolvedPath);
                Assert.IsTrue(EncryptedBundleCrypto.IsEncryptedHeader(onDisk));

                // Verify stream decryption directly from cached file matches original plaintext
                using (var fs = new FileStream(resolvedPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var dec = new EncryptedBundleStream(fs, key))
                {
                    var buf = new byte[plain.Length];
                    Assert.AreEqual(plain.Length, dec.Read(buf, 0, buf.Length));
                    Assert.AreEqual(plain, buf);
                }

                // A new version of the same bundle replaces the old one; other bundles stay.
                string Commit(string versionUri, string bundle)
                {
                    string path = EncryptedBundleCache.GetCacheFilePath(versionUri, null, tempRoot, bundle);
                    Directory.CreateDirectory(Path.GetDirectoryName(path));
                    File.WriteAllBytes(path + ".tmp", encrypted);
                    Assert.IsTrue(EncryptedBundleCache.CommitTempFile(path + ".tmp", path));
                    return path;
                }
                string heroesV1 = Commit("https://cdn/heroes_v1.bundle", "heroes");
                string maps = Commit("https://cdn/maps_v1.bundle", "maps");
                string heroesV2 = Commit("https://cdn/heroes_v2.bundle", "heroes");
                Assert.IsFalse(File.Exists(heroesV1));
                Assert.IsTrue(File.Exists(heroesV2) && File.Exists(maps));

                // A file cached before bundles had their own folder is moved, not downloaded again.
                Assert.IsTrue(EncryptedBundleCache.TryGetCachedFile(uri, out string moved, hash, tempRoot, "encrypted_assets"));
                Assert.IsFalse(File.Exists(cachePath));
                CollectionAssert.AreEqual(encrypted, File.ReadAllBytes(moved));

                // Clear cache
                EncryptedBundleCache.ClearCache(tempRoot);
                Assert.AreEqual(0L, EncryptedBundleCache.GetCacheSizeBytes(tempRoot));
            }
            finally
            {
                if (Directory.Exists(tempRoot))
                    Directory.Delete(tempRoot, recursive: true);
            }
        }

        [Test]
        public void SecurityPreBuildAuditor_CatchesObfuzBootstrap_ProviderRename_ReflectionTraps_AndSceneKeyLeaks()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"gc_sec_audit_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            try
            {
                // 1. ObfuzBootstrap without [ObfuzIgnore] -> Blocker Error
                string badBoot = Path.Combine(tempDir, "ObfuzBootstrap.cs");
                File.WriteAllText(badBoot, "internal static class ObfuzBootstrap { private static void Init() {} }");
                var r1 = new SecurityAuditReport();
                SecurityPreBuildAuditor.AuditObfuzBootstrap(r1, badBoot);
                Assert.IsTrue(r1.Findings.Any(f => f.Code == "OBFUZ_BOOTSTRAP_NO_IGNORE" && f.Severity == SecurityAuditSeverity.Error));

                // 2. Obfuz symbol rules missing EncryptedAssetBundleProvider -> Blocker Error; KeyVault applyToMembers=all -> Warning
                string badRules = Path.Combine(tempDir, "rules.xml");
                File.WriteAllText(badRules, "<obfuz><assembly name=\"Assembly-CSharp\"><type name=\"GameCoreSecurityKeyVault\" obName=\"false\" applyToMembers=\"all\" /></assembly></obfuz>");
                var r2 = new SecurityAuditReport();
                SecurityPreBuildAuditor.AuditObfuzSymbolRules(r2, new[] { badRules });
                Assert.IsTrue(r2.Findings.Any(f => f.Code == "OBFUZ_PROVIDER_RENAMED" && f.Severity == SecurityAuditSeverity.Error));
                Assert.IsTrue(r2.Findings.Any(f => f.Code == "OBFUZ_KEYVAULT_EXPOSED" && f.Severity == SecurityAuditSeverity.Warning));

                // 3. link.xml missing provider & containing .Tests -> Error + Warning
                string badLink = Path.Combine(tempDir, "link.xml");
                File.WriteAllText(badLink, "<linker><assembly fullname=\"My.Tests\" /></linker>");
                var r3 = new SecurityAuditReport();
                SecurityPreBuildAuditor.AuditLinkXml(r3, badLink, ManagedStrippingLevel.Medium, bundleEncEnabled: true);
                Assert.IsTrue(r3.Findings.Any(f => f.Code == "LINK_XML_NO_PROVIDER" && f.Severity == SecurityAuditSeverity.Error));
                Assert.IsTrue(r3.Findings.Any(f => f.Code == "LINK_XML_HAS_TESTS" && f.Severity == SecurityAuditSeverity.Warning));

                // 4. Reflection string traps + plaintext Scene _encryptionKey
                File.WriteAllText(Path.Combine(tempDir, "Trap.cs"), "public class Trap { void A() { Invoke(\"Boom\", 1f); } }");
                File.WriteAllText(Path.Combine(tempDir, "Demo.unity"), "  _encryptionKey: secret-plain-123\n");
                var r4 = new SecurityAuditReport();
                SecurityPreBuildAuditor.AuditReflectionTrapsInDirectory(r4, tempDir, obfuzEnabled: true);
                SecurityPreBuildAuditor.AuditScenePlaintextKeys(r4, tempDir);
                Assert.IsTrue(r4.Findings.Any(f => f.Code == "REFLECTION_STRING_CALL"));
                Assert.IsTrue(r4.Findings.Any(f => f.Code == "SCENE_PLAIN_KEY"));
            }
            finally
            {
                if (Directory.Exists(tempDir))
                    Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
