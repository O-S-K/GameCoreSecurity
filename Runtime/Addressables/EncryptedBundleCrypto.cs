using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace GameCore.Security
{
    /// <summary>
    /// Fast, seekable stream cipher for Unity AssetBundles / Addressables (defeats AssetRipper & AssetStudio).
    /// Header format: [4B Magic "GCSB"] [16B Random Per-Bundle Salt] [Encrypted UnityFS payload...]
    /// Because each byte's keystream depends only on (masterKey, salt, offset), AssetBundle.LoadFromStreamAsync
    /// can Seek randomly to any position in O(1) with zero extra memory allocation!
    /// </summary>
    public static class EncryptedBundleCrypto
    {
        public static readonly byte[] Magic = { (byte)'G', (byte)'C', (byte)'S', (byte)'B' };
        public const int SaltLength = 16;
        public const int HeaderLength = 4 + SaltLength; // 20 bytes
        private const int KeystreamTableSize = 4096;

        public static bool IsEncryptedHeader(byte[] data)
        {
            if (data == null || data.Length < HeaderLength) return false;
            return data[0] == Magic[0] && data[1] == Magic[1] && data[2] == Magic[2] && data[3] == Magic[3];
        }

        public static byte[] EncryptBytes(byte[] plainBytes, string masterKey)
        {
            if (plainBytes == null) throw new ArgumentNullException(nameof(plainBytes));
            if (string.IsNullOrEmpty(masterKey)) throw new ArgumentException("Master key must not be empty.", nameof(masterKey));

            // Avoid double-encrypting an already encrypted bundle
            if (IsEncryptedHeader(plainBytes))
                return plainBytes;

            var salt = new byte[SaltLength];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(salt);

            byte[] keystream = DeriveKeystreamTable(masterKey, salt);
            var output = new byte[HeaderLength + plainBytes.Length];
            Buffer.BlockCopy(Magic, 0, output, 0, Magic.Length);
            Buffer.BlockCopy(salt, 0, output, Magic.Length, SaltLength);

            Buffer.BlockCopy(plainBytes, 0, output, HeaderLength, plainBytes.Length);
            TransformInPlace(output, HeaderLength, plainBytes.Length, keystream, 0L);

            return output;
        }

        public static byte[] DecryptBytes(byte[] encryptedBytes, string masterKey)
        {
            if (encryptedBytes == null) throw new ArgumentNullException(nameof(encryptedBytes));
            if (!IsEncryptedHeader(encryptedBytes))
                return encryptedBytes; // Transparent passthrough for unencrypted UnityFS bundles

            if (string.IsNullOrEmpty(masterKey))
                throw new ArgumentException("Master key must not be empty.", nameof(masterKey));

            var salt = new byte[SaltLength];
            Buffer.BlockCopy(encryptedBytes, Magic.Length, salt, 0, SaltLength);
            byte[] keystream = DeriveKeystreamTable(masterKey, salt);

            int payloadLen = encryptedBytes.Length - HeaderLength;
            var plain = new byte[payloadLen];
            Buffer.BlockCopy(encryptedBytes, HeaderLength, plain, 0, payloadLen);
            TransformInPlace(plain, 0, payloadLen, keystream, 0L);

            return plain;
        }

        public static bool EncryptFileInPlace(string filePath, string masterKey)
        {
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return false;

            byte[] raw = File.ReadAllBytes(filePath);
            if (IsEncryptedHeader(raw)) return false;

            byte[] encrypted = EncryptBytes(raw, masterKey);
            string tmpPath = filePath + ".enc.tmp";
            File.WriteAllBytes(tmpPath, encrypted);
            File.Delete(filePath);
            File.Move(tmpPath, filePath);
            return true;
        }

        internal static byte[] DeriveKeystreamTable(string masterKey, byte[] salt)
        {
            var table = new byte[KeystreamTableSize];
            byte[] keyBytes = Encoding.UTF8.GetBytes(masterKey);

            using var sha = SHA256.Create();
            var blockInput = new byte[keyBytes.Length + salt.Length + 4];
            Buffer.BlockCopy(keyBytes, 0, blockInput, 0, keyBytes.Length);
            Buffer.BlockCopy(salt, 0, blockInput, keyBytes.Length, salt.Length);

            int written = 0;
            int blockIndex = 0;
            while (written < KeystreamTableSize)
            {
                int idxOffset = keyBytes.Length + salt.Length;
                blockInput[idxOffset] = (byte)(blockIndex & 0xFF);
                blockInput[idxOffset + 1] = (byte)((blockIndex >> 8) & 0xFF);
                blockInput[idxOffset + 2] = (byte)((blockIndex >> 16) & 0xFF);
                blockInput[idxOffset + 3] = (byte)((blockIndex >> 24) & 0xFF);

                byte[] hash = sha.ComputeHash(blockInput);
                int toCopy = Math.Min(hash.Length, KeystreamTableSize - written);
                Buffer.BlockCopy(hash, 0, table, written, toCopy);
                written += toCopy;
                blockIndex++;
            }

            return table;
        }

        internal static byte KeyByteAt(byte[] table, long payloadOffset)
        {
            int idx = (int)(payloadOffset & (KeystreamTableSize - 1));
            byte shiftMix = (byte)((payloadOffset >> 12) * 31);
            return (byte)(table[idx] ^ shiftMix);
        }

        /// <summary>
        /// High-throughput page-hoisted 64-bit SIMD-friendly XOR transform via MemoryMarshal.Cast&lt;byte, ulong&gt;
        /// (XORs 8 bytes per CPU instruction with zero unsafe code).
        /// Bit-for-bit identical to KeyByteAt(table, payloadOffset + i).
        /// </summary>
        internal static void TransformInPlace(byte[] buffer, int bufferOffset, int count, byte[] table, long payloadOffset)
        {
            int remaining = count;
            int dst = bufferOffset;
            long pos = payloadOffset;

            while (remaining > 0)
            {
                int pageOffset = (int)(pos & (KeystreamTableSize - 1));
                int chunk = Math.Min(remaining, KeystreamTableSize - pageOffset);
                byte shiftMix = (byte)((pos >> 12) * 31);

                int i = 0;
                if (chunk >= 8)
                {
                    ulong mix8 = shiftMix * 0x0101010101010101UL;
                    var dstU64 = MemoryMarshal.Cast<byte, ulong>(buffer.AsSpan(dst, chunk));
                    var tblU64 = MemoryMarshal.Cast<byte, ulong>(table.AsSpan(pageOffset, chunk));
                    int len64 = dstU64.Length;
                    for (int j = 0; j < len64; j++)
                        dstU64[j] ^= tblU64[j] ^ mix8;
                    i = len64 << 3;
                }

                for (; i < chunk; i++)
                    buffer[dst + i] ^= (byte)(table[pageOffset + i] ^ shiftMix);

                dst += chunk;
                pos += chunk;
                remaining -= chunk;
            }
        }
    }

    /// <summary>
    /// Zero-copy seekable read-only Stream that transparently decrypts an encrypted AssetBundle on the fly.
    /// Passes directly into Unity's AssetBundle.LoadFromStreamAsync(stream).
    /// </summary>
    public sealed class EncryptedBundleStream : Stream
    {
        private readonly Stream _inner;
        private readonly bool _leaveOpen;
        private readonly bool _isEncrypted;
        private readonly byte[] _keystream;
        private readonly long _payloadLength;
        private long _position;

        public bool IsEncrypted => _isEncrypted;

        public EncryptedBundleStream(Stream innerStream, string masterKey, bool leaveOpen = false)
        {
            _inner = innerStream ?? throw new ArgumentNullException(nameof(innerStream));
            _leaveOpen = leaveOpen;

            var header = new byte[EncryptedBundleCrypto.HeaderLength];
            _inner.Position = 0;
            int read = ReadExact(_inner, header, 0, header.Length);

            if (read == EncryptedBundleCrypto.HeaderLength && EncryptedBundleCrypto.IsEncryptedHeader(header))
            {
                if (string.IsNullOrEmpty(masterKey))
                    throw new InvalidOperationException("[GameCore.Security] Encrypted bundle encountered but BundleEncryptionKey is empty.");

                var salt = new byte[EncryptedBundleCrypto.SaltLength];
                Buffer.BlockCopy(header, EncryptedBundleCrypto.Magic.Length, salt, 0, EncryptedBundleCrypto.SaltLength);
                _keystream = EncryptedBundleCrypto.DeriveKeystreamTable(masterKey, salt);
                _isEncrypted = true;
                _payloadLength = Math.Max(0, _inner.Length - EncryptedBundleCrypto.HeaderLength);
            }
            else
            {
                // Transparent passthrough for unencrypted UnityFS bundles
                _isEncrypted = false;
                _inner.Position = 0;
                _payloadLength = _inner.Length;
            }

            _position = 0;
        }

        public override bool CanRead => true;
        public override bool CanSeek => _inner.CanSeek;
        public override bool CanWrite => false;
        public override long Length => _payloadLength;

        public override long Position
        {
            get => _position;
            set => Seek(value, SeekOrigin.Begin);
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (buffer == null) throw new ArgumentNullException(nameof(buffer));
            if (_position >= _payloadLength || count <= 0) return 0;

            long remaining = _payloadLength - _position;
            int toRead = (int)Math.Min(count, remaining);

            long physicalPos = _isEncrypted ? _position + EncryptedBundleCrypto.HeaderLength : _position;
            if (_inner.Position != physicalPos)
                _inner.Position = physicalPos;

            int actualRead = _inner.Read(buffer, offset, toRead);
            if (_isEncrypted && actualRead > 0)
            {
                EncryptedBundleCrypto.TransformInPlace(buffer, offset, actualRead, _keystream, _position);
            }

            _position += actualRead;
            return actualRead;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            long target = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => _payloadLength + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };

            if (target < 0) target = 0;
            if (target > _payloadLength) target = _payloadLength;

            _position = target;
            _inner.Position = _isEncrypted ? _position + EncryptedBundleCrypto.HeaderLength : _position;
            return _position;
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && !_leaveOpen)
                _inner.Dispose();
            base.Dispose(disposing);
        }

        private static int ReadExact(Stream s, byte[] buffer, int offset, int count)
        {
            int total = 0;
            while (total < count)
            {
                int r = s.Read(buffer, offset + total, count - total);
                if (r <= 0) break;
                total += r;
            }
            return total;
        }
    }
}
