// Independent stress sample, deliberately kept out of the original 50-method build.
using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
namespace Stress {
    public sealed class Node {
        public int Value;
        public Node Next;
        public Node Other;
        public int Transfer(int amount) {
            var p=Next.Next.Next.Next.Next.Next.Next.Next.Next.Next.Next.Next.Next.Next.Next.Next;
            p.Value=unchecked(p.Value+amount);
            Other.Value=unchecked(Other.Value+p.Value);
            return p.Value;
        }
        public int Traverse(int amount) {
            var seen=new Dictionary<Node,bool>();
            var todo=new Stack<Node>();
            todo.Push(this);
            int sum=0;
            while(todo.Count!=0) {
                var x=todo.Pop();
                if(x==null || seen.ContainsKey(x)) continue;
                seen.Add(x,true);
                x.Value=unchecked(x.Value+amount);
                sum=unchecked(sum+x.Value);
                todo.Push(x.Next);todo.Push(x.Other);
            }
            return sum;
        }
    }
    public interface IKey { int Get(); }
    public sealed class A : IKey { public int X; public int Get(){return X+1;} }
    public sealed class B : IKey { public int X; public int Get(){return X*2;} }
    public struct S : IKey { public int X; public int Get(){return X-3;} }
    public sealed class Registry<T> where T:IKey {
        public static int Hits;
        public readonly Dictionary<int,List<T>> Rows=new Dictionary<int,List<T>>();
        public V Apply<V>(T value,Func<T,V> project) {
            int k=value.Get();
            if(!Rows.ContainsKey(k)) Rows.Add(k,new List<T>());
            Rows[k].Add(value);
            Hits++;
            return project(value);
        }
    }
    public sealed class Counter {
        public int Value;
        private readonly object Sync=new object();
        public int Atomic(){return Interlocked.Increment(ref Value);}
        public int Locked(bool fail) {
            lock(Sync) {
                if(fail) throw new InvalidOperationException("locked");
                return ++Value;
            }
        }
        public void Race(Action gate) {
            var old=Value;
            gate();
            Value=old+1;
        }
    }
    public sealed class Wait : ICriticalNotifyCompletion {
        public bool Ready;
        public bool Fault;
        public CancellationToken Token;
        public int Value;
        public List<string> Events=new List<string>();
        public Queue<Action> Pending=new Queue<Action>();
        public Wait GetAwaiter() {Events.Add("awaiter");return this;}
        public bool IsCompleted { get { Events.Add("poll");return Ready; } }
        public void OnCompleted(Action action){Events.Add("safe");Pending.Enqueue(action);}
        public void UnsafeOnCompleted(Action action){Events.Add("unsafe");Pending.Enqueue(action);}
        public int GetResult() {
            Events.Add("get"); Token.ThrowIfCancellationRequested();
            if(Fault) throw new ArgumentException("get");
            return Value;
        }
    }
    public static class Cases {
        public static async Task<int> AwaitCustom(Wait w,bool cleanupFault) {
            try {
                try {
                    int x=await w;
                    w.Events.Add("resumed");
                    return unchecked(x*2);
                } catch(ArgumentException) {
                    w.Events.Add("caught");
                    return -7;
                } finally {
                    w.Events.Add("inner");
                    if(cleanupFault) throw new InvalidOperationException("cleanup");
                }
            } finally {
                w.Events.Add("outer");
            }
        }
        public static IEnumerable<int> Sequence(List<string> log,bool fail) {
            try {
                log.Add("enter");
                yield return 1;
                if(fail) throw new InvalidOperationException("sequence");
                yield return 2;
            } finally {log.Add("dispose");}
        }
        public static int Cleanup(List<string> log,int mode) {
            try {
                try {
                    if(mode!=0) throw new ArgumentException("body");
                    return 10;
                } finally {log.Add("inner");}
            } catch(ArgumentException) when(mode!=3) {
                log.Add("filter");
                if(mode==2) throw;
                return 20;
            } finally {log.Add("outer");}
        }
        public static int Concrete(A a,B b,S s) {
            return new Registry<A>().Apply<int>(a,x=>x.Get())+
                new Registry<B>().Apply<int>(b,x=>x.Get())+new Registry<S>().Apply<int>(s,x=>x.Get());
        }
    }
}
