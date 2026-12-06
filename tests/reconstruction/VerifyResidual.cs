// Compile twice against the original fixture and the recompiled ILSpy result.
// Emit deterministic observations attributed to each of the 19 historical entry points.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Fixture;

public static class VerifyResidual {
    const string Iter = "Fixture.Flow.<Count>c__Iterator0$$";
    static void Record(string method, object result) { Console.WriteLine(method+"\t"+result); }
    static string Attempt(Action fn) {
        try { fn(); return "ok"; } catch(Exception e){return e.GetType().FullName;}
    }
    static string Fields(object value) {
        return String.Join(",",value.GetType().GetFields(BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Instance)
            .OrderBy(f=>f.MetadataToken).Select(f=>Convert.ToString(f.GetValue(value))??"null"));
    }
    sealed class Pump : SynchronizationContext {
        public Queue<Action> Pending=new Queue<Action>();
        public override void Post(SendOrPostCallback d,object s){Pending.Enqueue(()=>d(s));}
    }
    sealed class Dummy : IAsyncStateMachine {
        public void MoveNext(){}
        public void SetStateMachine(IAsyncStateMachine state){}
    }
    static void StateSetter(string name,int suffix) {
        Type t=typeof(Flow).GetNestedTypes(BindingFlags.NonPublic).Single(x=>x.Name.Contains(name) && typeof(IAsyncStateMachine).IsAssignableFrom(x));
        string key="Fixture.Flow.<"+name+">c__async"+suffix+"$$SetStateMachine";
        IAsyncStateMachine m=(IAsyncStateMachine)Activator.CreateInstance(t,true);
        var d=new Dummy();
        Record(key,"null="+Attempt(()=>m.SetStateMachine(null)));
        m=(IAsyncStateMachine)Activator.CreateInstance(t,true);
        Record(key,"first="+Attempt(()=>m.SetStateMachine(d)));
        Record(key,"repeat="+Attempt(()=>m.SetStateMachine(d)));
        var builder=t.GetFields(BindingFlags.Instance|BindingFlags.NonPublic|BindingFlags.Public)
            .Single(f=>f.FieldType.Name.StartsWith("AsyncTaskMethodBuilder")).GetValue(m);
        bool found=false;
        foreach(var f in builder.GetType().GetFields(BindingFlags.NonPublic|BindingFlags.Instance)){
            var core=f.GetValue(builder);
            if(core==null)continue;
            foreach(var child in core.GetType().GetFields(BindingFlags.NonPublic|BindingFlags.Instance))
                if(Object.ReferenceEquals(child.GetValue(core),d)) found=true;
        }
        Record(key,"retained="+found);
        if(!found)throw new Exception("State-machine association lost");
    }
    static void TaskTrace(string name,int n,int cancellation) {
        var old=SynchronizationContext.Current; var pump=new Pump();
        try{
            SynchronizationContext.SetSynchronizationContext(pump);
            using (var c=new CancellationTokenSource()) {
                if(cancellation==1)c.Cancel();
                Task<int> t=name=="Award"?Flow.Award(n,c.Token):name=="DoubleAwait"?Flow.DoubleAwait(n,c.Token):Flow.Fault(n);
                string result=n+"/"+cancellation+" "+t.Status;
                if(cancellation==2)c.Cancel();
                for(int j=0;pump.Pending.Count>0 && j<10;j++){
                    pump.Pending.Dequeue()();
                    result+=">"+t.Status;
                    if(cancellation==3 && j==0)c.Cancel();
                }
                if(!t.IsCompleted || pump.Pending.Count!=0)throw new Exception("unresolved continuation");
                result+=t.IsCanceled?":canceled":t.IsFaulted?":"+t.Exception.InnerException.GetType().Name:":"+t.Result;
                Record("Fixture.Flow$$"+name,result);
            }
        }finally{SynchronizationContext.SetSynchronizationContext(old);}
    }
    static void Iterator(int n) {
        var seq=Flow.Count(n);
        Record("Fixture.Flow$$Count",n+" initial="+Fields(seq));
        object raw=Activator.CreateInstance(seq.GetType(),true);
        Record(Iter+".ctor",Fields(raw));
        string g=Iter+"System.Collections.Generic.IEnumerable<int>.GetEnumerator";
        string u=Iter+"System.Collections.IEnumerable.GetEnumerator";
        var a=seq.GetEnumerator();var b=seq.GetEnumerator();
        Record(g,"first="+ReferenceEquals(seq,a)+" second="+ReferenceEquals(seq,b)+" "+Fields(b));
        var seq2=Flow.Count(n);var x=((IEnumerable)seq2).GetEnumerator();var y=((IEnumerable)seq2).GetEnumerator();
        Record(u,"first="+ReferenceEquals(seq2,x)+" second="+ReferenceEquals(seq2,y)+" "+Fields(y));
        Record("Fixture.Flow$$Count","values="+String.Join(",",seq));
        for(int j=0;j<4;j++){
            Record(Iter+"System.Collections.Generic.IEnumerator<int>.get_Current",j+"="+a.Current);
            object boxed=((IEnumerator)a).Current;
            Record(Iter+"System.Collections.IEnumerator.get_Current",j+"="+boxed+":"+boxed.GetType().Name);
            Record(Iter+"Reset",Attempt(()=>((IEnumerator)a).Reset())+" "+Fields(a));
            a.MoveNext();
        }
        b.MoveNext(); b.Dispose();
        Record(Iter+"Dispose","early="+Fields(b)+" next="+b.MoveNext());
        b.Dispose(); Record(Iter+"Dispose","again="+Fields(b));
        a.Dispose(); Record(Iter+"Dispose","completed="+Fields(a));
        ((IDisposable)x).Dispose();((IDisposable)y).Dispose();
        var seq3=Flow.Count(n);
        var start=new ManualResetEventSlim(false);
        var results=new IEnumerator<int>[8];
        var threads=Enumerable.Range(0,8).Select(i=>new Thread(()=>{start.Wait();results[i]=seq3.GetEnumerator();})).ToArray();
        foreach(var t in threads)t.Start(); start.Set();
        foreach(var t in threads)if(!t.Join(5000))throw new TimeoutException();
        int reused=results.Count(q=>ReferenceEquals(q,seq3));
        Record(g,"parallel reuse="+reused+" distinct="+results.Distinct().Count());
        if(reused!=1 || results.Distinct().Count()!=8)throw new Exception("compare-exchange mismatch");
        foreach(var q in results)q.Dispose();
    }
    public static void Main() {
        Record("Fixture.Wallet$$.ctor",Fields(new Wallet()));
        Record("Fixture.Premium$$.ctor",Fields(new Premium()));
        var acct=new Account(); Record("Fixture.Account$$.ctor",(acct.Left==null)+"/"+(acct.Right==null));
        StateSetter("Award",1); StateSetter("DoubleAwait",2); StateSetter("Fault",3);
        foreach(int n in new[]{int.MinValue,-1,0,1,10,int.MaxValue}){
            Iterator(n);
            for(int j=0;j<4;j++){
                if(j<3)TaskTrace("Award",n,j);
                TaskTrace("DoubleAwait",n,j);
            }
            TaskTrace("Fault",n,0);
            foreach(bool f in new[]{true,false}){
                Record("Fixture.Flow$$PickNumber",Flow.PickNumber(f,n,unchecked(-n+1)));
                var a=new string('A',3);var b=new string('A',3);
                Record("Fixture.Flow$$PickText","chosen="+ReferenceEquals(f?a:b,Flow.PickText(f,a,b))
                    +" null="+(Flow.PickText(f,null,b)==null));
            }
        }
    }
}
