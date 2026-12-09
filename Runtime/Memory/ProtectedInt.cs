using System;
using System.Runtime.CompilerServices;

namespace GameCore.Security
{
    /// <summary>
    /// Memory-obscured integer that defeats RAM scanners (GameGuardian / Cheat Engine) by storing
    /// (value ^ rotatingKey) alongside a decoy shadow field to detect direct memory editing.
    /// </summary>
    [Serializable]
    public struct ProtectedInt : IEquatable<ProtectedInt>, IComparable<ProtectedInt>
    {
        private static int s_KeySeed = 0x5A3C9E17;

        private int _key;
        private int _hiddenValue;
        private int _fakeValue;
        private bool _initialized;

        public ProtectedInt(int value)
        {
            _key = NextKey();
            _hiddenValue = value ^ _key;
            _fakeValue = value;
            _initialized = true;
        }

        public int Value
        {
            get
            {
                if (!_initialized) return 0;
                int decrypted = _hiddenValue ^ _key;
                if (_fakeValue != decrypted)
                {
                    SecurityEvents.Raise(SecurityViolationType.MemoryTampered, $"ProtectedInt mismatch (expected={decrypted}, shadow={_fakeValue})");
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
            int current = Value;
            Value = current;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static int NextKey()
        {
            unchecked
            {
                int x = s_KeySeed;
                x ^= x << 13;
                x ^= (int)((uint)x >> 17);
                x ^= x << 5;
                if (x == 0) x = 0x3D7F1B29;
                s_KeySeed = x;
                return x;
            }
        }

        public static implicit operator ProtectedInt(int value) => new(value);
        public static implicit operator int(ProtectedInt value) => value.Value;

        public static ProtectedInt operator +(ProtectedInt a, int b) => new(a.Value + b);
        public static ProtectedInt operator -(ProtectedInt a, int b) => new(a.Value - b);
        public static ProtectedInt operator *(ProtectedInt a, int b) => new(a.Value * b);
        public static ProtectedInt operator /(ProtectedInt a, int b) => new(a.Value / b);
        public static ProtectedInt operator ++(ProtectedInt a) => new(a.Value + 1);
        public static ProtectedInt operator --(ProtectedInt a) => new(a.Value - 1);

        public bool Equals(ProtectedInt other) => Value == other.Value;
        public override bool Equals(object obj) => obj is ProtectedInt other && Equals(other);
        public override int GetHashCode() => Value.GetHashCode();
        public int CompareTo(ProtectedInt other) => Value.CompareTo(other.Value);
        public override string ToString() => Value.ToString();
    }
}
