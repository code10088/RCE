// Self-authored stress fixture only. All thread schedules have bounded waits.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Stress;
public static class VerifyStress {
    static void Record(string id,object result){Console.WriteLine(id+"\t"+result);}
    static void Require(bool yes){if(!yes)throw new Exception("fixture invariant failed");}
    static void Spawn(int count, Action<int> work) {
        var start=new ManualResetEventSlim(false);var errors=new Exception[count];
        var threads=Enumerable.Range(0,count).Select(i=>new Thread(()=>{
            try{start.Wait();work(i);}catch(Exception e){errors[i]=e;}
        }){IsBackground=true}).ToArray();
        foreach(var t in threads)t.Start();
        start.Set();
        foreach(var t in threads)if(!t.Join(10000))throw new TimeoutException();
        foreach(var e in errors)if(e!=null)throw e;
    }
    static void Graph(int depth,bool alias) {
        var nodes=new Node[depth];
        for(int i=0;i<depth;i++)nodes[i]=new Node{Value=i};
        for(int i=0;i<depth;i++) {
            nodes[i].Next=nodes[(i+1)%depth];
            nodes[i].Other=nodes[(i*17+3)%depth];
        }
        nodes[0].Other=nodes[alias?16%depth:0];
        int result=nodes[0].Transfer(17);
        int sum=nodes[0].Traverse(-3);
        Require(sum==nodes.Sum(x=>x.Value));
        int fingerprint=0;
        foreach(var n in nodes)fingerprint=unchecked(fingerprint*31+n.Value);
        Record("graph",depth+" alias="+alias+" result="+result+" sum="+sum+" hash="+fingerprint);
    }
    static void Generics() {
        var a=new A{X=5};var b=new B{X=7};var s=new S{X=13};
        var first=new Registry<A>();var second=new Registry<B>();var val=new Registry<S>();
        int p=Registry<A>.Hits,q=Registry<B>.Hits,r=Registry<S>.Hits;
        var id=first.Apply<A>(a,x=>x);
        var str=first.Apply<string>(a,x=>x.Get().ToString());
        var pair=second.Apply<KeyValuePair<B,int>>(b,x=>new KeyValuePair<B,int>(x,x.Get()));
        var boxed=val.Apply<object>(s,x=>x);
        Require(ReferenceEquals(a,id) && ReferenceEquals(pair.Key,b) && ((S)boxed).X==13);
        Require(first.Rows[6].Count==2 && second.Rows[14].Count==1 && val.Rows[10].Count==1);
        Require(Registry<A>.Hits-p==2 && Registry<B>.Hits-q==1 && Registry<S>.Hits-r==1);
        Record("shared-generic",str+"|"+pair.Value+"|"+((S)boxed).Get()+"|"+Cases.Concrete(a,b,s));
        Record("generic-static",Registry<A>.Hits+"|"+Registry<B>.Hits+"|"+Registry<S>.Hits);
        try {first.Apply<int>(a,x=>{throw new ArgumentException();});throw new Exception("no throw");}
        catch(ArgumentException){Record("generic-exception",first.Rows[6].Count+"|"+Registry<A>.Hits);}
    }
    static void Race(int count) {
        var c=new Counter();
        Spawn(count,i=>{for(int j=0;j<1000;j++)c.Atomic();});
        Require(c.Value==1000*count);Record("atomic",count+" workers value="+c.Value);
        c.Value=0;
        Spawn(count,i=>{for(int j=0;j<200;j++)c.Locked(false);});
        Require(c.Value==200*count);Record("monitor",count+" workers value="+c.Value);
        try {c.Locked(true);throw new Exception("no throw");}catch(InvalidOperationException){}
        Spawn(1,i=>c.Locked(false));Require(c.Value==200*count+1);Record("lock-release",c.Value);
        c.Value=0;
        using(var barrier=new Barrier(count)){
            Spawn(count,i=>c.Race(()=>{if(!barrier.SignalAndWait(4000))throw new TimeoutException();}));
        }
        Require(c.Value==1); Record("forced-lost-update",count+" workers value="+c.Value);
    }
    static void Await(bool ready,bool fault,bool cleanup,int phase) {
        using(var cts=new CancellationTokenSource()){
            var w=new Wait { Ready=ready, Value=23, Fault=fault, Token=cts.Token };
            if(phase==1)cts.Cancel();
            var task=Cases.AwaitCustom(w,cleanup);
            string first=task.Status.ToString();
            Require(task.IsCompleted==ready && w.Pending.Count==(ready?0:1));
            if(phase==2)cts.Cancel();
            if(!ready)w.Pending.Dequeue()();
            Require(task.IsCompleted && w.Pending.Count==0);
            string outcome=task.IsFaulted?task.Exception.InnerException.GetType().Name+":"+task.Exception.InnerException.Message:
                task.IsCanceled?"canceled":task.Result.ToString();
            string expected=cleanup?"InvalidOperationException:cleanup":phase==1||(!ready&&phase==2)?"canceled":fault?"-7":"46";
            Require(expected==outcome);
            Require(w.Events.Count(x=>x=="inner")==1 && w.Events.Count(x=>x=="outer")==1);
            Require(w.Events[w.Events.Count-2]=="inner" && w.Events.Last()=="outer");
            Record("custom-await",ready+"/"+fault+"/"+cleanup+"/"+phase+" "+first+"->"+outcome+" "+String.Join(",",w.Events));
        }
    }
    static void Cleanup() {
        for(int mode=0;mode<=3;mode++){
            var log=new List<string>();string result;
            try {result=Cases.Cleanup(log,mode).ToString();}catch(Exception e){result=e.GetType().Name+":"+e.Message;}
            Require(result==(mode==0?"10":mode==1?"20":"ArgumentException:body"));
            Require(String.Join(",",log)==(mode==1||mode==2?"inner,filter,outer":"inner,outer"));
            Record("filter-finally",mode+" "+result+" "+String.Join(",",log));
        }
        for(int stop=0;stop<4;stop++) {
            var log=new List<string>();var it=Cases.Sequence(log,stop==2).GetEnumerator();
            string result="";
            try {
                if(stop!=0){Require(it.MoveNext());result+=it.Current;}
                if(stop>=2){if(it.MoveNext())result+=it.Current;if(it.MoveNext())throw new Exception("unexpected");}
            }catch(InvalidOperationException e){result+=e.Message;}
            finally{it.Dispose();it.Dispose();}
            Require(log.Count(x=>x=="dispose")== (stop==0?0:1));
            Record("iterator-finally",stop+" "+result+" "+String.Join(",",log));
        }
    }
    public static void Main(){
        foreach(var d in new[]{1,2,17,257,4096,32768}){Graph(d,true);Graph(d,false);}
        Generics();Generics();
        for(int repeat=0;repeat<3;repeat++)foreach(var n in new[]{2,4,8})Race(n);
        foreach(bool r in new[]{false,true})foreach(bool f in new[]{false,true})
            foreach(bool c in new[]{false,true})for(int p=0;p<3;p++)Await(r,f,c,p);
        Cleanup();
    }
}
