"""Generate a runner for the recovered source only. Input contains IDs and vectors, no answers."""

from .pair_codegen import ident

HEAD = r"""
using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;

public static class CandidateProbe {
    sealed class Pump : SynchronizationContext {
        public Queue<Action> ready=new Queue<Action>();
        public override void Post(SendOrPostCallback d,object state){ready.Enqueue(()=>d(state));}
    }
    sealed class Sample : IAsyncStateMachine {
        public void MoveNext() {}
        public void SetStateMachine(IAsyncStateMachine x) {}
    }
    static string Schedule(Func<CancellationToken,Task<int>> f,int phase){
        var old=SynchronizationContext.Current;
        var pump=new Pump();
        SynchronizationContext.SetSynchronizationContext(pump);
        try {
            using(var c=new CancellationTokenSource()){
                if(phase==0)c.Cancel();
                var task=f(c.Token);
                var trace=new List<string>();
                for(int tick=1;!task.IsCompleted && tick<20;tick++){
                    trace.Add("pending");
                    if(phase==tick)c.Cancel();
                    pump.ready.Dequeue()();
                }
                if(pump.ready.Count!=0 || !task.IsCompleted)throw new Exception("schedule incomplete");
                trace.Add(task.IsCanceled?"canceled":task.IsFaulted?"fault="+task.Exception.InnerException.GetType().Name:"result="+task.Result);
                return String.Join(">",trace);
            }
        } finally { SynchronizationContext.SetSynchronizationContext(old); }
    }
    static string Constructor(object obj){
        foreach(var f in obj.GetType().GetFields(BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic))
            if(!object.Equals(f.GetValue(obj),f.FieldType.IsValueType?Activator.CreateInstance(f.FieldType):null))return "nonzero";
        return "default";
    }
    static string Select(Func<bool,string,string,string> fn,int[] a){
        string left=a[1]==0?null:new string('S',3);
        string right=a[2]==0?null:a[1]==a[2]?left:new string('S',3);
        string v=fn(a[0]!=0,left,right);
        if(v==null)return "null";
        if(ReferenceEquals(left,right)&&ReferenceEquals(v,left))return "alias";
        if(ReferenceEquals(left,v))return "left";
        if(ReferenceEquals(right,v))return "right";
        return "other";
    }
    static string Run(int index,int[] a) {
        switch(index) {
"""
TAIL = r"""
          default: throw new ArgumentOutOfRangeException();
        }
    }
    public static void Main() {
        string s;
        while((s=Console.ReadLine())!=null){
            var t=s.Split(' ');
            var a=t.Skip(2).Select(Int32.Parse).ToArray();
            try {Console.WriteLine(t[0]+"\t"+Run(Int32.Parse(t[1]),a));}
            catch(Exception e){Console.WriteLine(t[0]+"\t"+"error="+e.GetType().Name);}
        }
    }
}
"""


def code(role, container, ns):
    k = role["kind"]
    cs = ident(role["cs"])
    if k == "constructor":
        return "return Constructor(new " + ns + "." + cs + "());"
    path = container + "." + cs
    if k == "cursor_ctor":
        return "return Constructor(new " + path + "());"
    if k == "select_int":
        return "return " + path + "(a[0]!=0,a[1],a[2]).ToString();"
    if k == "select_string":
        return "return Select(" + path + ",a);"
    if k == "async_entry":
        return "return Schedule(ct=>" + path + "(a[0]" + (",ct" if role["token"] else "") + "),a[1]);"
    if k == "setter":
        return (
            "var m=new "
            + path
            + """();
            var dummy=new Sample();
            if(a[0]==2)m.SetStateMachine(dummy);
            try {m.SetStateMachine(a[0]==0?null:new Sample());}
            catch(Exception e){return e.GetType().Name;}
            var fields=BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic;
            foreach(var f in m.builder.GetType().GetFields(fields)){
                var core=f.GetValue(m.builder);
                if(core==null)continue;
                foreach(var child in core.GetType().GetFields(fields))
                    if(child.GetValue(core) is Sample)return "assigned";
            }
            return "not-retained";"""
        )
    cls = container + "." + ident(role["cursor"])
    s = "Func<" + cls + ',string> snap=x=>x.seed+","+x.current+","+(x.disposing?1:0)+","+x.state;\n'
    if k in ("typed_current", "boxed_current"):
        s = ""
    if k == "iterator_factory":
        return (
            s
            + "var it=("
            + cls
            + ")"
            + path
            + """(a[0]);
            string trace=snap(it);
            it.state=0;
            for(int i=0;i<4;i++)trace+="|"+(it.MoveNext()?1:0)+":"+snap(it);
            return trace;"""
        )
    s += "var it=new " + cls + "{seed=a[0]};\n"
    if k in ("plain_enum", "generic_enum"):
        interface = "IEnumerable<int>" if k == "generic_enum" else "IEnumerable"
        return (
            s
            + """it.state=a[1];
            var trace=new List<string>();
            for(int i=0;i<2;i++){
                var y=("""
            + cls
            + """ )(("""
            + interface
            + """)it).GetEnumerator();
                trace.Add((ReferenceEquals(y,it)?"same":"new")+":"+snap(y));
            }
            return String.Join("|",trace);"""
        )
    s += "for(int i=0;i<a[1];i++)it.MoveNext();\n"
    if k == "typed_current":
        return s + "return ((IEnumerator<int>)it).Current.ToString();"
    if k == "boxed_current":
        return s + 'var boxed=((IEnumerator)it).Current; return boxed.GetType().Name+":"+boxed;'
    if k == "dispose":
        return (
            s
            + 'it.Dispose(); var once=snap(it); it.Dispose();return once+"|"+snap(it)+"|"+(it.MoveNext()?1:0);'
        )
    if k == "reset":
        return (
            s
            + 'try {it.Reset();return "no_throw|"+snap(it);}catch(Exception e){return e.GetType().Name+"|"+snap(it);}'
        )
    raise ValueError(k)


def driver(family):
    ns = "Recovered." + family.namespace
    return (
        HEAD
        + "\n".join(
            "case " + str(i) + ": {\n" + code(role, ns + "." + family.owner, ns) + "\n}"
            for i, role in enumerate(family.roles.values())
        )
        + TAIL
    )
