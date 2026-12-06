using System;
using N=Recovered.Stress.Node;
using O=Stress.Node;
public static class VerifyHeap {
    public static void Main() {
        foreach(int depth in new[]{1,2,17,257,4096,32768})
        foreach(bool shared in new[]{false,true})
        foreach(int amount in new[]{0,-1,17,int.MaxValue}) {
            var a=new O[depth];var b=new N[depth];
            for(int i=0;i<depth;i++){a[i]=new O{Value=i};b[i]=new N{Value=i};}
            for(int i=0;i<depth;i++){a[i].Next=a[(i+1)%depth];b[i].Next=b[(i+1)%depth];}
            int other=shared?16%depth:0;
            a[0].Other=a[other];b[0].Other=b[other];
            if(a[0].Transfer(amount)!=b[0].Transfer(amount))throw new Exception("Return mismatch");
            for(int i=0;i<depth;i++)if(a[i].Value!=b[i].Value)throw new Exception("Object mismatch");
            Console.WriteLine("transfer\t"+depth+"/"+shared+"/"+amount);
        }
    }
}
