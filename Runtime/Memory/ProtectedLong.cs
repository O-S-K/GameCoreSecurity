using System;
using System.Runtime.CompilerServices;

namespace GameCore.Security
{
    /// <summary>
    /// Memory-obscured 64-bit integer for high-value economies (Gold, Gems, XP, Score) defeating RAM scanners.
    /// </summary>
    [Serializable]
    public struct ProtectedLong : IEquatable<ProtectedLong>, IComparable<ProtectedLong>
    {
        private static long s_KeySeed = 0x4E21B8A97C53D10FL;

        private long _key;
        private long _hiddenValue;
        private long _fakeValue;
        private bool _initialized;

        public ProtectedLong(long value)
        {
            _key = NextKey();
            _hiddenValue = value ^ _key;
            _fakeValue = value;
            _initialized = true;
        }

        public long Value
        {
            get
            {
                if (!_initialized) return 0L;
                long decrypted = _hiddenValue ^ _key;
                if (_fakeValue != decrypted)
                {
                    SecurityEvents.Raise(SecurityViolationType.MemoryTampered, $"ProtectedLong mismatch (expected={decrypted}, shadow={_fakeValue})");
                    _fakeValue = decrypted;
                }
                return decrypted;
            }
            set
            {
                _key = NextKey();
                _hiddenValue = value ^ _key;
                _fakeValue = value;
                _initialized = true;
            }
        }

        public void RandomizeKey()
        {
            long current = Value;
            Value = current;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static long NextKey()
        {
            unchecked
            {
                long x = s_KeySeed;
                x ^= x << 13;
                x ^= (long)((ulong)x >> 7);
                x ^= x << 17;
                if (x == 0) x = 0x1A2B3C4D5E6F7891L;
                s_KeySeed = x;
                return x;
            }
        }

        public static implicit operator ProtectedLong(long value) => new(value);
        public static implicit operator long(ProtectedLong value) => value.Value;

        public static ProtectedLong operator +(ProtectedLong a, long b) => new(a.Value + b);
        public static ProtectedLong operator -(ProtectedLong a, long b) => new(a.Value - b);
        public static ProtectedLong operator *(ProtectedLong a, long b) => new(a.Value * b);
        public static ProtectedLong operator /(ProtectedLong a, long b) => new(a.Value / b);

        public bool Equals(ProtectedLong other) => Value == other.Value;
        public override bool Equals(object obj) => obj is ProtectedLong other && Equals(other);
        public override int GetHashCode() => Value.GetHashCode();
        public int CompareTo(ProtectedLong other) => Value.CompareTo(other.Value);
        public override string ToString() => Value.ToString();
    }
}
