using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace GameCore.Security
{
    /// <summary>
    /// Memory-obscured float that defeats RAM scanners (GameGuardian / Cheat Engine) using IEEE-754 bit-XOR
    /// with a rotating key and shadow tamper detection.
    /// </summary>
    [Serializable]
    public struct ProtectedFloat : IEquatable<ProtectedFloat>, IComparable<ProtectedFloat>
    {
        private static int s_KeySeed = 0x2F91C4B3;

        private int _key;
        private int _hiddenBits;
        private float _fakeValue;
        private bool _initialized;

        public ProtectedFloat(float value)
        {
            _key = NextKey();
            _hiddenBits = FloatToIntBits(value) ^ _key;
            _fakeValue = value;
            _initialized = true;
        }

        public float Value
        {
            get
            {
                if (!_initialized) return 0f;
                float decrypted = IntBitsToFloat(_hiddenBits ^ _key);
                if (Math.Abs(_fakeValue - decrypted) > 0.0001f && !(float.IsNaN(_fakeValue) && float.IsNaN(decrypted)))
                {
                    SecurityEvents.Raise(SecurityViolationType.MemoryTampered, $"ProtectedFloat mismatch (expected={decrypted}, shadow={_fakeValue})");
                    _fakeValue = decrypted;
                }
                return decrypted;
            }
            set
            {
                _key = NextKey();
                _hiddenBits = FloatToIntBits(value) ^ _key;
                _fakeValue = value;
                _initialized = true;
            }
        }

        public void RandomizeKey()
        {
            float current = Value;
            Value = current;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct FloatIntUnion
        {
            [FieldOffset(0)] public float FloatValue;
            [FieldOffset(0)] public int IntValue;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static int FloatToIntBits(float value)
        {
            var u = default(FloatIntUnion);
            u.FloatValue = value;
            return u.IntValue;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static float IntBitsToFloat(int bits)
        {
            var u = default(FloatIntUnion);
            u.IntValue = bits;
            return u.FloatValue;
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
                if (x == 0) x = 0x71A5E319;
                s_KeySeed = x;
                return x;
            }
        }

        public static implicit operator ProtectedFloat(float value) => new(value);
        public static implicit operator float(ProtectedFloat value) => value.Value;

        public static ProtectedFloat operator +(ProtectedFloat a, float b) => new(a.Value + b);
        public static ProtectedFloat operator -(ProtectedFloat a, float b) => new(a.Value - b);
        public static ProtectedFloat operator *(ProtectedFloat a, float b) => new(a.Value * b);
        public static ProtectedFloat operator /(ProtectedFloat a, float b) => new(a.Value / b);

        public bool Equals(ProtectedFloat other) => Math.Abs(Value - other.Value) < 0.0001f;
        public override bool Equals(object obj) => obj is ProtectedFloat other && Equals(other);
        public override int GetHashCode() => Value.GetHashCode();
        public int CompareTo(ProtectedFloat other) => Value.CompareTo(other.Value);
        public override string ToString() => Value.ToString();
    }
}
