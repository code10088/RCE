using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
namespace Fixture {
    public class Wallet {
        public int Coins, Stars, Steps;
        public virtual int Apply(int delta) {
            Coins = unchecked(Coins + delta);
            Steps = unchecked(Steps + 1);
            return Coins ^ Stars;
        }
        public int Redeem(int cost) {
            if (Coins < cost) return -1;
            Coins = unchecked(Coins - cost);
            Stars = unchecked(Stars + 1);
            return Coins;
        }
    }
    public sealed class Premium : Wallet {
        public override int Apply(int delta) {
            Coins = unchecked(Coins + delta * 2);
            return Coins;
        }
    }
    public class Account {
        public Wallet Left;
        public Wallet Right;
        public int Credit(int delta) {
            Left.Coins = unchecked(Left.Coins + delta);
            Right.Stars = unchecked(Right.Stars + Left.Coins);
            return Right.Coins ^ Right.Stars;
        }
    }
    public static class Flow {
        public static int Dispatch(Wallet target, int delta) { return target.Apply(delta); }
        public static T Pick<T>(bool first, T x, T y) { return first ? x : y; }
        public static int PickNumber(bool first, int x, int y) { return Pick<int>(first, x, y); }
        public static string PickText(bool first, string x, string y) { return Pick<string>(first, x, y); }
        public static IEnumerable<int> Count(int n) {
            yield return n;
            yield return n + 1;
        }
        public static async Task<int> Award(int n, CancellationToken token) {
            token.ThrowIfCancellationRequested();
            await Task.Yield();
            token.ThrowIfCancellationRequested();
            return n + 4;
        }
        public static async Task<int> DoubleAwait(int n, CancellationToken token) {
            await Task.Yield();
            token.ThrowIfCancellationRequested();
            await Task.Yield();
            token.ThrowIfCancellationRequested();
            return n - 3;
        }
        public static async Task<int> Fault(int n) {
            await Task.Yield();
            if (n < 0) throw new ArgumentException();
            return n;
        }
    }
}
