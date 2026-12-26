using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using UnityEngine;

namespace GameCore.Security
{
    /// <summary>
    /// Manages on-disk caching of STILL-ENCRYPTED (GCSB) AssetBundles under Application.persistentDataPath/gc_bundle_cache.
    /// Benefits:
    /// 1. Remote CDN/Cloudflare R2 bundles are downloaded ONCE instead of re-downloaded on every launch.
    /// 2. Android jar:file:// bundles are extracted encrypted to disk once and streamed via AssetBundle.LoadFromStreamAsync,
    ///    eliminating the 2x managed RAM spike of LoadFromMemoryAsync on low-RAM mobile devices.
    /// 3. Cached files on disk remain 100% GCSB-encrypted (AssetRipper/UABE still cannot read them).
    /// </summary>
    public static class EncryptedBundleCache
    {
        public const string CacheFolderName = "gc_bundle_cache";

        public static string GetCacheDirectory(string customRoot = null)
        {
            string root = string.IsNullOrEmpty(customRoot) ? Application.persistentDataPath : customRoot;
            return Path.Combine(root, CacheFolderName);
        }

        /// <summary>
        /// <paramref name="bundleName"/> is the name a bundle keeps across versions. Each name gets its own folder, so
        /// <see cref="CommitTempFile"/> can delete the versions it replaces.
        /// </summary>
        public static string GetCacheFilePath(string uri, string versionHash = null, string customRoot = null, string bundleName = null)
        {
            string cacheKey = string.IsNullOrEmpty(versionHash) ? uri : $"{uri}|{versionHash}";
            string hashHex = ComputeSha256Hex(cacheKey);
            string dir = GetCacheDirectory(customRoot);
            if (!string.IsNullOrEmpty(bundleName))
                dir = Path.Combine(dir, ComputeSha256Hex(bundleName).Substring(0, 32));
            return Path.Combine(dir, $"{hashHex}.gcsb");
        }

        public static bool TryGetCachedFile(string uri, out string cachePath, string versionHash = null, string customRoot = null, string bundleName = null)
        {
            cachePath = GetCacheFilePath(uri, versionHash, customRoot, bundleName);
            if (!string.IsNullOrEmpty(bundleName) && !File.Exists(cachePath))
            {
                // Downloaded before each bundle had its own folder: move it instead of downloading it again.
                string oldPath = GetCacheFilePath(uri, versionHash, customRoot);
                if (File.Exists(oldPath)) CommitTempFile(oldPath, cachePath);
            }
            if (!File.Exists(cachePath))
                return false;

            try
            {
                var info = new FileInfo(cachePath);
                return info.Length > 0;
            }
            catch
            {
                return false;
            }
        }

        public static bool CommitTempFile(string tempPath, string finalCachePath)
        {
            if (string.IsNullOrEmpty(tempPath) || !File.Exists(tempPath))
                return false;

            try
            {
                string dir = Path.GetDirectoryName(finalCachePath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    Directory.CreateDirectory(dir);

                if (File.Exists(finalCachePath))
                    File.Delete(finalCachePath);

                File.Move(tempPath, finalCachePath);
                DeleteOldVersions(finalCachePath);
                return true;
            }
            catch
            {
                TryDeleteFile(tempPath);
                return false;
            }
        }

        private static void DeleteOldVersions(string currentPath)
        {
            string dir = Path.GetDirectoryName(currentPath);
            if (string.IsNullOrEmpty(dir) || Path.GetFileName(dir) == CacheFolderName) return; // files directly in the root belong to different bundles

            foreach (string file in Directory.GetFiles(dir, "*.gcsb"))
            {
                if (Path.GetFileName(file) != Path.GetFileName(currentPath))
                    TryDeleteFile(file); // a version that is still loaded can be locked; the next commit removes it
            }
        }

        public static void Invalidate(string cachePath)
        {
            TryDeleteFile(cachePath);
        }

        public static long GetCacheSizeBytes(string customRoot = null)
        {
            string dir = GetCacheDirectory(customRoot);
            if (!Directory.Exists(dir)) return 0L;

            long total = 0L;
            var files = Directory.GetFiles(dir, "*", SearchOption.AllDirectories);
            for (int i = 0; i < files.Length; i++)
            {
                try { total += new FileInfo(files[i]).Length; }
                catch { /* ignore transient file locks */ }
            }
            return total;
        }

        public static void ClearCache(string customRoot = null)
        {
            string dir = GetCacheDirectory(customRoot);
            if (!Directory.Exists(dir)) return;
            try
            {
                Directory.Delete(dir, recursive: true);
            }
            catch (Exception ex)
            {
                Debug.LogWarning($"[GameCore.Security] Failed clearing encrypted bundle cache '{dir}': {ex.Message}");
            }
        }

        private static void TryDeleteFile(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch { /* ignore */ }
        }

        private static string ComputeSha256Hex(string input)
        {
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(input ?? string.Empty));
                var sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                    sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }
    }
}
