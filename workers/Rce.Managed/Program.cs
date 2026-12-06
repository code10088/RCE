using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.Metadata;

if (args.Length!=2) throw new ArgumentException("expected an assembly and a new output directory");
var dll=Path.GetFullPath(args[0]);
var dest=Path.GetFullPath(args[1]);
using var file=File.OpenRead(dll);
using var pe=new PEReader(file);
var md=pe.GetMetadataReader();
var assembly=md.GetString(md.GetAssemblyDefinition().Name);
var references=md.AssemblyReferences.Select(h=>md.GetString(md.GetAssemblyReference(h).Name)).ToArray();
if (assembly=="Il2CppDummyDll" || references.Contains("Il2CppDummyDll"))
    throw new InvalidDataException("Rejecting placeholder assembly");
Directory.CreateDirectory(dest);
string Owner(TypeDefinitionHandle h) {
    var pieces=new Stack<string>();
    var seen=new HashSet<TypeDefinitionHandle>();
    while(!h.IsNil) {
        if (!seen.Add(h) || seen.Count>128) throw new InvalidDataException("invalid nested type");
        var t=md.GetTypeDefinition(h);
        pieces.Push(md.GetString(t.Name));
        if(!t.Namespace.IsNil) pieces.Push(md.GetString(t.Namespace));
        h=t.GetDeclaringType();
    }
    return string.Join(".",pieces);
}
CSharpDecompiler Decompiler(bool lowered) {
    var settings = new DecompilerSettings(LanguageVersion.CSharp7_3) {
        YieldReturn=!lowered, AsyncAwait=!lowered, AsyncEnumerator=false,
        ThrowOnAssemblyResolveErrors=false, UseDebugSymbols=false, FileScopedNamespaces=false,
        AnonymousMethods=!lowered, LockStatement=!lowered, UseExpressionBodyForCalculatedGetterOnlyProperties=false
    };
    var resolver=new UniversalAssemblyResolver(dll,false,null);
    resolver.AddSearchDirectory(Path.GetDirectoryName(dll)!);
    var dc=new CSharpDecompiler(dll,resolver,settings);
    dc.AstTransforms.Add(new ICSharpCode.Decompiler.CSharp.Transforms.EscapeInvalidIdentifiers());
    return dc;
}
var raw=Decompiler(true);
var high=Decompiler(false);
var decoder=new IlEvidence(md,Owner);
var records=new List<object>();
var signatures=new List<object>();
var wanted=JsonSerializer.Deserialize<int[]>(Console.In.ReadToEnd())!.ToHashSet();
foreach (var h in md.MethodDefinitions) {
    var id=MetadataTokens.GetToken(h);
    var m=md.GetMethodDefinition(h);
    var owner=Owner(m.GetDeclaringType());
    var name=md.GetString(m.Name);
    var label=owner+"$$"+name;
    var methodSpec=md.GetBlobBytes(m.Signature);
    var parameters=m.GetParameters().Count(p=>md.GetParameter(p).SequenceNumber!=0);
    signatures.Add(new {token=id,label,parameters});
    if(wanted.Count>0 && !wanted.Contains(id)) continue;
    if(m.RelativeVirtualAddress==0 || (m.ImplAttributes & System.Reflection.MethodImplAttributes.CodeTypeMask)!=System.Reflection.MethodImplAttributes.IL)
        continue;
    var body=pe.GetMethodBody(m.RelativeVirtualAddress);
    var bytes=body.GetILBytes()!;
    var exceptions=body.ExceptionRegions.Select(e=>new {
        kind=e.Kind.ToString(),start=e.TryOffset,length=e.TryLength,handler=e.HandlerOffset,
        handler_length=e.HandlerLength,filter=e.Kind==ExceptionRegionKind.Filter ? e.FilterOffset : -1,
        catch_token=e.CatchType.IsNil?0:MetadataTokens.GetToken(e.CatchType),catch_type=decoder.Name(e.CatchType)
    }).ToArray();
    string code;
    try { code=raw.DecompileAsString(h); }
    catch(Exception ex) { code="";Console.Error.WriteLine(label+" "+ex.GetType().Name); }
    records.Add(new {token=id,label,parameters,il=Convert.ToHexString(bytes),
        il_sha256=Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
        signature=Convert.ToHexString(methodSpec),exceptions,events=decoder.Scan(bytes), code});
}
var json=new JsonSerializerOptions{WriteIndented=true};
File.WriteAllText(Path.Combine(dest,"metadata.json"),JsonSerializer.Serialize(new {
    assembly, mvid=md.GetGuid(md.GetModuleDefinition().Mvid),references,signatures,records},json));
foreach(var pair in new[]{("lowered.cs",raw),("readable.cs",high)})
    File.WriteAllText(Path.Combine(dest,pair.Item1),pair.Item2.DecompileWholeModuleAsString());
Console.WriteLine($"{assembly}: {records.Count} IL bodies");
