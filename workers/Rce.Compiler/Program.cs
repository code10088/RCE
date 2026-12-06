// Only the checked expression language below can enter compiled code.
// No target DLL is loaded. No MSBuild input is accepted from a case.
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Runtime.Loader;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

static bool Valid(ExpressionSyntax e, int n) => e switch {
    IdentifierNameSyntax id => Enumerable.Range(0,n).Any(i => id.Identifier.Text == "p" + i),
    LiteralExpressionSyntax lit => lit.Token.Value is int or uint or long,
    ParenthesizedExpressionSyntax par => Valid(par.Expression,n),
    CastExpressionSyntax c => (c.Type.ToString() is "int" or "uint") && Valid(c.Expression,n),
    PrefixUnaryExpressionSyntax un => (un.OperatorToken.Text is "-" or "~" or "!") && Valid(un.Operand,n),
    ConditionalExpressionSyntax sel => Valid(sel.Condition,n) && Valid(sel.WhenTrue,n) && Valid(sel.WhenFalse,n),
    BinaryExpressionSyntax b => (b.OperatorToken.Text is "+" or "-" or "*" or "<<" or ">>" or "|" or "&" or "^"
        or "<" or ">" or "<=" or ">=" or "!=" or "==" or "&&" or "||") && Valid(b.Left,n) && Valid(b.Right,n),
    _ => false
};

static string Check(string s, int arity) {
    if (s.Length > 8192 || s.Count(c=>c=='(')>256 || s.Any(c=>!(char.IsAsciiLetterOrDigit(c) ||
        " ()+-*~!<>=|&^?:".Contains(c)))) throw new Exception("Expression outside language limits");
    var e = SyntaxFactory.ParseExpression(s, consumeFullText:true);
    if (e.ContainsDiagnostics || !Valid(e, arity)) throw new Exception("Disallowed expression");
    return e.NormalizeWhitespace().ToFullString();
}

if (args.Length == 2 && args[0] == "--inspect") {
    using var stream=File.OpenRead(args[1]);
    using var pe=new PEReader(stream);
    var md=pe.GetMetadataReader();
    var assembly=md.GetString(md.GetAssemblyDefinition().Name);
    var refsFound=md.AssemblyReferences.Select(h=>md.GetString(md.GetAssemblyReference(h).Name)).ToArray();
    var placeholder=refsFound.Contains("Il2CppDummyDll") || assembly=="Il2CppDummyDll";
    var methods=new List<object>();
    foreach(var handle in md.MethodDefinitions) {
        var method=md.GetMethodDefinition(handle);
        var owner=md.GetTypeDefinition(method.GetDeclaringType());
        var ns=md.GetString(owner.Namespace);
        var type=(ns.Length==0?"":ns+".")+md.GetString(owner.Name);
        var name=type+"$$"+md.GetString(method.Name);
        var il=method.RelativeVirtualAddress==0 || (method.ImplAttributes & MethodImplAttributes.CodeTypeMask)!=MethodImplAttributes.IL
            ?null:pe.GetMethodBody(method.RelativeVirtualAddress).GetILBytes();
        var origin=placeholder?"dummy":il==null?"no_il":il.Length<=2?"short_il":"il_present";
        methods.Add(new { name,token=MetadataTokens.GetToken(handle),origin,bytes=il?.Length,
            sha256=il==null?null:Convert.ToHexString(SHA256.HashData(il)).ToLowerInvariant() });
    }
    Console.Write(JsonSerializer.Serialize(new {assembly,placeholder,methods,mvid=md.GetGuid(md.GetModuleDefinition().Mvid)}));
    return;
}

if (args.Length == 1 && args[0] == "--bind") {
    var task = JsonSerializer.Deserialize<Bind>(Console.In.ReadToEnd())!;
    var unit = CSharpSyntaxTree.ParseText(task.text).GetCompilationUnitRoot();
    if (unit.ContainsDiagnostics || unit.ContainsDirectives) throw new Exception("Invalid or conditional target file");
    foreach (var replacement in task.edits) {
        var matches = unit.DescendantNodes().OfType<MethodDeclarationSyntax>().Where(m => {
            var owner = string.Join(".", m.Ancestors().Reverse().Select(a => a switch {
                BaseNamespaceDeclarationSyntax ns => ns.Name.ToString(),
                ClassDeclarationSyntax cls => cls.Identifier.Text, _ => "" }).Where(s => s.Length > 0));
            return owner == replacement.owner && m.Identifier.Text == replacement.name &&
                m.ReturnType.ToString()=="int" && m.TypeParameterList is null &&
                m.Modifiers.Any(SyntaxKind.StaticKeyword) && m.ParameterList.Parameters.Count==replacement.arity &&
                m.ParameterList.Parameters.All(p=>p.Type?.ToString()=="int" && p.Modifiers.Count==0);
        }).ToArray();
        if(matches.Length!=1) throw new Exception("No unique static int target: "+replacement.name);
        var target=matches[0];
        var stmt=target.Body?.Statements;
        var ex = target.ExpressionBody?.Expression as ThrowExpressionSyntax;
        var thrown=ex?.Expression ?? (stmt?.Count==1 ? (stmt.Value[0] as ThrowStatementSyntax)?.Expression : null);
        if (thrown is not ObjectCreationExpressionSyntax obj ||
            obj.Type.ToString() is not ("NotImplementedException" or "System.NotImplementedException"))
            throw new Exception("Refusing to replace a non-placeholder method");
        var expr=SyntaxFactory.ParseExpression(Check(replacement.expr,replacement.arity));
        var ids=expr.DescendantNodesAndSelf().OfType<IdentifierNameSyntax>();
        expr=expr.ReplaceNodes(ids,(n,_)=>SyntaxFactory.IdentifierName(
            target.ParameterList.Parameters[int.Parse(n.Identifier.Text.Substring(1))].Identifier.Text));
        var body=SyntaxFactory.ParseStatement("{ return unchecked("+expr.NormalizeWhitespace().ToFullString()+"); }")
            as BlockSyntax;
        unit=unit.ReplaceNode(target,target.WithBody(body).WithExpressionBody(null).WithSemicolonToken(default)
            .WithTrailingTrivia(target.GetTrailingTrivia()));
    }
    Console.Write(JsonSerializer.Serialize(new {text=unit.ToFullString()}));
    return;
}

var refs = new[] {MetadataReference.CreateFromFile(typeof(int).Assembly.Location)};
if (args.Length == 1 && args[0] == "--compile-check") {
    var tree=CSharpSyntaxTree.ParseText(Console.In.ReadToEnd(),new CSharpParseOptions(LanguageVersion.CSharp9));
    var project=CSharpCompilation.Create("RceStaticCheck", new[]{tree},refs,
        new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary,allowUnsafe:false));
    using var memory=new MemoryStream();
    var output=project.Emit(memory);
    Console.Write(JsonSerializer.Serialize(new {ok=output.Success, diagnostics=output.Diagnostics.Take(10).Select(d=>d.ToString()).ToArray()}));
    return;
}
var result = new List<object>();
var tasks = JsonSerializer.Deserialize<Row[]>(Console.In.ReadToEnd())!;
foreach (var row in tasks) {
    try {
        if (row.arity is < 0 or > 32) throw new Exception("Invalid arity");
        string expr = Check(row.expr,row.arity);
        string parameters = string.Join(", ",Enumerable.Range(0,row.arity).Select(i=>"int p"+i));
        string body = "public static int Invoke("+parameters+") => unchecked("+expr+");";
        string mutant = "public static int Mutant("+parameters+") => unchecked((" + expr + ") ^ 1);";
        var probes = row.probes.Select((x,i)=>"public static bool C"+i+"("+parameters+") => unchecked("+Check(x,row.arity)+");");
        var source="public static class Candidate {"+body+mutant+string.Join("\n",probes)+"}";
        var syntax=CSharpSyntaxTree.ParseText(source, new CSharpParseOptions(LanguageVersion.CSharp9));
        var compilation=CSharpCompilation.Create("Method_"+Guid.NewGuid().ToString("N"), new[]{syntax}, refs,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, optimizationLevel:OptimizationLevel.Release));
        using var dll=new MemoryStream();
        var emitted=compilation.Emit(dll);
        if (!emitted.Success) throw new Exception(string.Join("\n",emitted.Diagnostics.Take(5)));
        var values = new List<object>();
        if (row.inputs.Length>0) {
            dll.Position=0;
            var context=new AssemblyLoadContext(null,isCollectible:true);
            try {
                var type=context.LoadFromStream(dll).GetType("Candidate")!;
                foreach (var input in row.inputs) {
                    var a=input.Cast<object>().ToArray();
                    values.Add(new { value=type.GetMethod("Invoke")!.Invoke(null,a),
                        mutant=type.GetMethod("Mutant")!.Invoke(null,a),
                        branches=Enumerable.Range(0,row.probes.Length).Select(i=>type.GetMethod("C"+i)!.Invoke(null,a)).ToArray() });
                }
            } finally { context.Unload(); }
        }
        result.Add(new {ok=true,body,values});
    } catch (Exception e) { result.Add(new {ok=false,error=e.Message}); }
}
Console.Write(JsonSerializer.Serialize(result));
record Edit(string owner,string name,int arity,string expr);
record Bind(string text,Edit[] edits);
record Row(int arity,string expr,string[] probes,int[][] inputs);
