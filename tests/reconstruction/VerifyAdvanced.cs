using System;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
using Original = Fixture;
using Candidate = Recovered.Fixture;

// The editor test project contains only the repository fixture and its generated candidate.
public static class VerifyAdvanced {
    sealed class QueueContext : SynchronizationContext {
        public readonly Queue<Action> Q = new Queue<Action>();
        public override void Post(SendOrPostCallback cb, object state) { Q.Enqueue(()=>cb(state)); }
    }

    static int total;
    static void Same(object a, object b, string label) {
        if (!object.Equals(a,b)) throw new Exception(label+" expected "+a+" actual "+b);
        total++;
    }

    static string Trace(Func<CancellationToken,Task<int>> invoke, int phase) {
        var prior=SynchronizationContext.Current;
        var ctx=new QueueContext();
        using(var token=new CancellationTokenSource()) {
            try {
                SynchronizationContext.SetSynchronizationContext(ctx);
                if(phase==1) token.Cancel();
                var task=invoke(token.Token);
                var events=task.Status.ToString();
                if(phase==2) token.Cancel();
                for(int i=0;ctx.Q.Count>0 && i<16;i++) {
                    ctx.Q.Dequeue()();
                    if (i==0 && phase==3) token.Cancel();
                    events+="|"+task.Status;
                }
                if(!task.IsCompleted || ctx.Q.Count!=0) throw new Exception("Unfinished continuation");
                if(task.IsCanceled) return events+"|canceled";
                if(task.IsFaulted) return events+"|"+task.Exception.InnerException.GetType().FullName;
                return events+"|"+task.Result;
            } finally { SynchronizationContext.SetSynchronizationContext(prior); }
        }
    }

    public static void Run() {
        foreach(int n in new[]{int.MinValue,-1,0,1,9,10,int.MaxValue}) {
            foreach(bool flag in new[]{false,true}) {
                Original.Wallet a=flag?(Original.Wallet)new Original.Premium():new Original.Wallet();
                Candidate.Wallet b=flag?(Candidate.Wallet)new Candidate.Premium():new Candidate.Wallet();
                a.Coins=b.Coins=8;
                a.Stars=b.Stars=7;
                Same(Original.Flow.Dispatch(a,n),Candidate.Flow.Dispatch(b,n),"virtual return");
                Same(a.Coins,b.Coins,"virtual coins");
                Same(a.Steps,b.Steps,"virtual steps");
                Same(a.Redeem(n),b.Redeem(n),"redeem return");
                Same(a.Coins,b.Coins,"redeem coins");
                Same(a.Stars,b.Stars,"redeem stars");
                var c=new Original.Account { Left=a,Right=flag?a:new Original.Wallet{Coins=42} };
                var d=new Candidate.Account { Left=b,Right=flag?b:new Candidate.Wallet{Coins=42} };
                Same(c.Credit(n),d.Credit(n),"nested return");
                Same(c.Left.Coins,d.Left.Coins,"nested coins");
                Same(c.Right.Stars,d.Right.Stars,"nested stars");
                Same(Original.Flow.Pick(flag,n,9),Candidate.Flow.Pick(flag,n,9),"generic int");
                object x=new object(),y=new object();
                Same(Original.Flow.Pick(flag,x,y),Candidate.Flow.Pick(flag,x,y),"reference identity");
                Same(Original.Flow.Pick<string>(flag,null,"text"),Candidate.Flow.Pick<string>(flag,null,"text"),"null");
                using(var u=Original.Flow.Count(n).GetEnumerator())
                using(var v=Candidate.Flow.Count(n).GetEnumerator()) {
                    for(int i=0;i<4;i++) {
                        var has=u.MoveNext();
                        Same(has,v.MoveNext(),"iterator cursor");
                        if(!has) break;
                        Same(u.Current,v.Current,"yielded value");
                        if(flag)break;
                    }
                }
            }
            foreach(int phase in new[]{0,1,2}) {
                var expected=Trace(t=>Original.Flow.Award(n,t),phase);
                var actual=Trace(t=>Candidate.Flow.Award(n,t),phase);
                Same(expected,actual,"award scheduling");
                UnityEngine.Debug.Log("RCE_TRACE award "+n+" "+phase+" "+actual);
            }
            foreach(int phase in new[]{0,1,2,3}) {
                var expected=Trace(t=>Original.Flow.DoubleAwait(n,t),phase);
                var actual=Trace(t=>Candidate.Flow.DoubleAwait(n,t),phase);
                Same(expected,actual,"multiple continuations");
                UnityEngine.Debug.Log("RCE_TRACE double "+n+" "+phase+" "+actual);
            }
            var fault=Trace(t=>Candidate.Flow.Fault(n),0);
            Same(Trace(t=>Original.Flow.Fault(n),0),fault,"exception");
            UnityEngine.Debug.Log("RCE_TRACE fault "+n+" "+fault);
        }
        UnityEngine.Debug.Log("RCE_ADVANCED_OK "+total);
    }
}
