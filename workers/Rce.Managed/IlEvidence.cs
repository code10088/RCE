using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Collections.Immutable;
using System.Buffers.Binary;

// Resolve signatures with their generic context. Never Assembly.Load the input.
sealed class IlEvidence : ISignatureTypeProvider<string,object?> {
    readonly MetadataReader md;
    readonly Func<TypeDefinitionHandle,string> owner;
    public IlEvidence(MetadataReader m, Func<TypeDefinitionHandle,string> o){md=m; owner=o;}
    static readonly Dictionary<ushort,OpCode> Ops=typeof(OpCodes).GetFields()
        .Where(f=>f.FieldType==typeof(OpCode)).Select(f=>(OpCode)f.GetValue(null)!)
        .ToDictionary(o=>unchecked((ushort)o.Value));
    public string GetTypeFromDefinition(MetadataReader r,TypeDefinitionHandle h,byte k)=> owner(h);
    public string GetTypeFromReference(MetadataReader r,TypeReferenceHandle h,byte k) {
        var t=r.GetTypeReference(h);
        return (t.Namespace.IsNil ? "" : r.GetString(t.Namespace)+".")+r.GetString(t.Name);
    }
    public string GetTypeFromSpecification(MetadataReader r,object? c,TypeSpecificationHandle h,byte k)
        =>r.GetTypeSpecification(h).DecodeSignature(this,c);
    public string GetArrayType(string t,ArrayShape s)=>t+"["+new string(',',s.Rank-1)+"]";
    public string GetByReferenceType(string t)=>t+"&";
    public string GetFunctionPointerType(MethodSignature<string> s)=>"fnptr("+String.Join(",",s.ParameterTypes)+")";
    public string GetGenericInstantiation(string t,ImmutableArray<string> a)=>t+"<"+String.Join(",",a)+">";
    public string GetGenericMethodParameter(object? c,int n)=>"!!"+n;
    public string GetGenericTypeParameter(object? c,int n)=>"!"+n;
    public string GetModifiedType(string m,string t,bool req)=>t;
    public string GetPinnedType(string t)=>t+" pinned";
    public string GetPointerType(string t)=>t+"*";
    public string GetPrimitiveType(PrimitiveTypeCode c)=>c.ToString();
    public string GetSZArrayType(string t)=>t+"[]";
    public string Name(EntityHandle h) {
        if(h.IsNil)return "";
        switch(h.Kind) {
            case HandleKind.TypeDefinition:return owner((TypeDefinitionHandle)h);
            case HandleKind.TypeReference:return GetTypeFromReference(md,(TypeReferenceHandle)h,0);
            case HandleKind.TypeSpecification:return GetTypeFromSpecification(md,null,(TypeSpecificationHandle)h,0);
            case HandleKind.MethodDefinition:
                var d=md.GetMethodDefinition((MethodDefinitionHandle)h);return owner(d.GetDeclaringType())+"::"+md.GetString(d.Name);
            case HandleKind.MemberReference:
                var r=md.GetMemberReference((MemberReferenceHandle)h);return Name(r.Parent)+"::"+md.GetString(r.Name);
            case HandleKind.FieldDefinition:
                var f=md.GetFieldDefinition((FieldDefinitionHandle)h);return owner(f.GetDeclaringType())+"::"+md.GetString(f.Name);
            case HandleKind.MethodSpecification:
                var spec=md.GetMethodSpecification((MethodSpecificationHandle)h);
                return Name(spec.Method)+"<"+String.Join(",",spec.DecodeSignature(this,null))+">";
            default:return h.Kind.ToString();
        }
    }
    public List<object> Scan(byte[] il) {
        var output=new List<object>();
        int I32(int i)=>BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(i,4));
        for(int i=0;i<il.Length;) {
            int start=i;
            ushort value=il[i++];
            if(value==0xfe)value=(ushort)(0xfe00|il[i++]);
            if(!Ops.TryGetValue(value,out var op))throw new BadImageFormatException("invalid IL opcode");
            int n=op.OperandType switch {
                OperandType.InlineNone=>0,
                OperandType.ShortInlineI or OperandType.ShortInlineBrTarget or OperandType.ShortInlineVar=>1,
                OperandType.InlineVar=>2,
                OperandType.InlineI8 or OperandType.InlineR=>8,
                OperandType.InlineSwitch=>checked(4+I32(i)*4),
                _=>4
            };
            if(n<0||n>il.Length-i)throw new BadImageFormatException("IL operand outside body");
            string? target=null;
            if(op.OperandType is OperandType.InlineMethod or OperandType.InlineField or OperandType.InlineType or OperandType.InlineTok)
                target=Name(MetadataTokens.EntityHandle(I32(i)));
            if(target!=null || op.Name is "throw" or "rethrow" or "endfilter" or "endfinally" or "volatile." or "leave" or "leave.s" or "calli")
                output.Add(new {offset=start,op=op.Name,target});
            i+=n;
        }
        return output;
    }
}
