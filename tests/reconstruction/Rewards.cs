// Ground truth for the offline fixture only. Never passed to the native generator.
namespace Fixture {
    public static class Rewards {
        public static int Offset(int x) => unchecked(x + 17);
        public static int Reduce(int x) => unchecked(x - 5);
        public static int Triple(int x) => unchecked(x * 3);
        public static int Product(int x, int y) => unchecked(x * y);
        public static int Total(int x, int y) => unchecked(x + y);
        public static int Difference(int x, int y) => unchecked(x - y);
        public static int Mask(int x) => x & 255;
        public static int Toggle(int x) => x ^ 31;
        public static int Enable(int x) => x | 128;
        public static int Invert(int x) => ~x;
        public static int Negative(int x) => unchecked(-x);
        public static int Scale(int x) => x << 3;
        public static int Half(int x) => x >> 1;
        public static int Bonus(int x) => x < 1 ? 3 : unchecked(x + 10);
        public static int Max(int x, int y) => x > y ? x : y;
        public static int Min(int x, int y) => x < y ? x : y;
        public static int Threshold(int x) => x >= 10 ? 1 : 0;
        public static int Linear(int x, int y) => unchecked(4 * x + y);
        public static int Combine(int x, int y) => (x ^ y) & 255;
        public static int Constant(int x) => 42;
    }
}
