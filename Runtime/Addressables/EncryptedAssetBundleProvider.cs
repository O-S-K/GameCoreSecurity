using System;
using System.ComponentModel;
using System.IO;
using UnityEngine;
using UnityEngine.Networking;
using UnityEngine.ResourceManagement.ResourceLocations;
using UnityEngine.ResourceManagement.ResourceProviders;

namespace GameCore.Security
{
    /// <summary>
    /// Custom Addressables AssetBundleProvider that transparently decrypts GCSB-encrypted bundles:
    /// - Local files (Windows/macOS/iOS): streams directly via AssetBundle.LoadFromStreamAsync (zero extra RAM copy).
    /// - Android jar:file:// & Remote CDN/Cloudflare R2 URLs: streams encrypted bytes directly to
    ///   persistentDataPath/gc_bundle_cache/<sha256>.gcsb (remains 100% GCSB-encrypted on disk!),
    ///   then opens via AssetBundle.LoadFromStreamAsync (zero re-download from CDN + zero 2x RAM spike!).
    /// - WebGL / read-only fallback: decrypts in memory via LoadFromMemoryAsync.
    /// - Unencrypted bundles (UnityFS): automatically passes through cleanly without breaking Dev builds.
    /// </summary>
    [DisplayName("GameCore Encrypted AssetBundle Provider")]
    [UnityEngine.Scripting.Preserve]
    public sealed class EncryptedAssetBundleProvider : AssetBundleProvider
    {
        private sealed class EncryptedBundleResource : IAssetBundleResource
        {
            private AssetBundle _bundle;
            private Stream _ownedStream;
            private ProvideHandle _provideHandle;
            private UnityWebRequestAsyncOperation _webOp;
            private AssetBundleCreateRequest _bundleOp;
            private string _key;
            private string _activeCachePath;

            public AssetBundle GetAssetBundle() => _bundle;

            public void StartLocalStream(ProvideHandle handle, string filePath, string key, string cachePathToInvalidateOnError = null)
            {
                _provideHandle = handle;
                _key = key;
                _activeCachePath = cachePathToInvalidateOnError;

                try
                {
                    var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                    _ownedStream = new EncryptedBundleStream(fs, key, leaveOpen: false);
                    _bundleOp = AssetBundle.LoadFromStreamAsync(_ownedStream);
                    _bundleOp.completed += OnBundleCreated;
                }
                catch (Exception ex)
                {
                    DisposeStream();
                    if (!string.IsNullOrEmpty(_activeCachePath))
                        EncryptedBundleCache.Invalidate(_activeCachePath);
                    SecurityEvents.Raise(SecurityViolationType.BundleIntegrityFailed, $"Failed local encrypted bundle '{filePath}': {ex.Message}");
                    _provideHandle.Complete<EncryptedBundleResource>(null, false, ex);
                }
            }

            public void StartCachedWebOrJarLoad(ProvideHandle handle, string uri, string versionHash, string key)
            {
                _provideHandle = handle;
                _key = key;

#if UNITY_WEBGL && !UNITY_EDITOR
                // WebGL does not support FileStream-backed LoadFromStreamAsync; use in-memory decrypt fallback
                StartInMemoryWebLoad(handle, uri, key);
                return;
#else
                // 1. Check encrypted disk cache first (zero network traffic, zero RAM spike!)
                if (EncryptedBundleCache.TryGetCachedFile(uri, out string cachedPath, versionHash))
                {
                    StartLocalStream(handle, cachedPath, key, cachePathToInvalidateOnError: cachedPath);
                    return;
                }

                // 2. Stream download directly to a temporary encrypted file on disk (0 managed byte[] allocation!)
                string cacheDir = EncryptedBundleCache.GetCacheDirectory();
                try
                {
                    if (!Directory.Exists(cacheDir))
                        Directory.CreateDirectory(cacheDir);
                }
                catch
                {
                    StartInMemoryWebLoad(handle, uri, key);
                    return;
                }

                string tempPath = $"{cachedPath}.{Guid.NewGuid():N}.tmp";
                var req = new UnityWebRequest(uri, UnityWebRequest.kHttpVerbGET)
                {
                    downloadHandler = new DownloadHandlerFile(tempPath) { removeFileOnAbort = true }
                };

                _webOp = req.SendWebRequest();
                _webOp.completed += _ =>
                {
                    using (req)
                    {
                        if (req.result != UnityWebRequest.Result.Success)
                        {
                            EncryptedBundleCache.Invalidate(tempPath);
                            // On some Android devices, DownloadHandlerFile cannot read jar:file:// APK entries directly;
                            // transparently fall back to UnityWebRequest.Get + LoadFromMemoryAsync!
                            if (!string.IsNullOrEmpty(uri) && uri.StartsWith("jar:", StringComparison.OrdinalIgnoreCase))
                            {
                                StartInMemoryWebLoad(handle, uri, key);
                                return;
                            }
                            _provideHandle.Complete<EncryptedBundleResource>(null, false,
                                new Exception($"EncryptedAssetBundleProvider failed loading '{uri}': {req.error}"));
                            return;
                        }

                        if (!EncryptedBundleCache.CommitTempFile(tempPath, cachedPath))
                        {
                            // Fallback if atomic move failed (e.g. concurrent loader already committed cachePath)
                            if (!EncryptedBundleCache.TryGetCachedFile(uri, out cachedPath, versionHash))
                            {
                                StartInMemoryWebLoad(handle, uri, key);
                                return;
                            }
                        }

                        StartLocalStream(handle, cachedPath, key, cachePathToInvalidateOnError: cachedPath);
                    }
                };
#endif
            }

            private void StartInMemoryWebLoad(ProvideHandle handle, string uri, string key)
            {
                _provideHandle = handle;
                _key = key;

                var req = UnityWebRequest.Get(uri);
                _webOp = req.SendWebRequest();
                _webOp.completed += _ =>
                {
                    using (req)
                    {
                        if (req.result != UnityWebRequest.Result.Success)
                        {
                            _provideHandle.Complete<EncryptedBundleResource>(null, false,
                                new Exception($"EncryptedAssetBundleProvider failed loading '{uri}': {req.error}"));
                            return;
                        }

                        try
                        {
                            byte[] raw = req.downloadHandler.data;
                            byte[] plain = EncryptedBundleCrypto.DecryptBytes(raw, _key);
                            _bundleOp = AssetBundle.LoadFromMemoryAsync(plain);
                            _bundleOp.completed += OnBundleCreated;
                        }
                        catch (Exception ex)
                        {
                            SecurityEvents.Raise(SecurityViolationType.BundleIntegrityFailed, $"Failed decrypting bundle '{uri}': {ex.Message}");
                            _provideHandle.Complete<EncryptedBundleResource>(null, false, ex);
                        }
                    }
                };
            }

            private void OnBundleCreated(UnityEngine.AsyncOperation op)
            {
                _bundle = _bundleOp != null ? _bundleOp.assetBundle : null;
                if (_bundle != null)
                {
                    _provideHandle.Complete(this, true, null);
                }
                else
                {
                    DisposeStream();
                    if (!string.IsNullOrEmpty(_activeCachePath))
                        EncryptedBundleCache.Invalidate(_activeCachePath);
                    _provideHandle.Complete<EncryptedBundleResource>(null, false,
                        new Exception("[GameCore.Security] Decrypted AssetBundle failed to load (wrong BundleEncryptionKey or corrupted file)."));
                }
            }

            public void Unload()
            {
                if (_bundle != null)
                {
                    _bundle.Unload(true);
                    _bundle = null;
                }
                DisposeStream();
            }

            private void DisposeStream()
            {
                if (_ownedStream != null)
                {
                    _ownedStream.Dispose();
                    _ownedStream = null;
                }
            }
        }

        public override void Provide(ProvideHandle providerInterface)
        {
            var cfg = GameCoreSecurityConfigSO.LoadActive();
            string masterKey = GameCoreSecurityConfigSO.ResolveActiveBundleKey();
            if (cfg == null || !cfg.EnableBundleEncryption || string.IsNullOrEmpty(masterKey))
            {
                base.Provide(providerInterface);
                return;
            }

            string path = providerInterface.ResourceManager.TransformInternalId(providerInterface.Location);
            var resource = new EncryptedBundleResource();

            if (!string.IsNullOrEmpty(path) && !path.Contains("://") && File.Exists(path))
            {
                resource.StartLocalStream(providerInterface, path, masterKey);
            }
            else
            {
                string versionHash = null;
                if (providerInterface.Location.Data is AssetBundleRequestOptions opts && !string.IsNullOrEmpty(opts.Hash))
                    versionHash = opts.Hash;
                else
                    versionHash = Application.version;

                resource.StartCachedWebOrJarLoad(providerInterface, path, versionHash, masterKey);
            }
        }

        public override void Release(IResourceLocation location, object asset)
        {
            if (asset is EncryptedBundleResource encryptedResource)
            {
                encryptedResource.Unload();
                return;
            }
            base.Release(location, asset);
        }
    }
}
