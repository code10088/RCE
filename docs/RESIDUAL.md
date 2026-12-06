# RCE · 剩余方法恢复和压力验证

## 如何读结果

本轮针对旧案例 out/mixed-run 冻结的 50 个符号方法。原测试选出的 20 个整型方法和 11 个高级目标从本轮分母中排除，后者有 3 个异步候选，不等同于 11 个都通过纯原生差分。剩下 19 个方法由 4 个构造器、6 个迭代器辅助方法、3 个 SetStateMachine、2 个泛型包装器和 4 个入口组成。没有改写原案例的历史状态。

该构建保留了真正含方法体的 GameCode.dll。本轮通过同版本 Unity IL2CPP 与 NDK 再次编译托管程序集，重新生成的 ELF 和 global-metadata.dat 各自与旧案例 SHA-256 一致。再按程序集、类型、方法定义令牌、参数个数和原生地址关联。ILSpy 关闭自动折叠 async 和 yield 的功能后导出显式状态机，保留每条方法的 IL 与异常区域。空的默认构造器有调用基类的真实 IL，编译器可以在类源码中隐式生成它们。

验证器在不同目录加载原 DLL 与由 lowered.cs 重新编译的 DLL。比较返回值、对象身份、重复注册状态机时的异常、提前释放、重复枚举、并发首次枚举、取消和故障。另在编辑器中导入还原的 C# 并重复对照。这里的“通过”只涵盖记录的输入和调度，不能推导商业游戏完整恢复率或 Android Player 的全部行为。

## 一般用法

前提是 Python 3.10+、.NET 10 SDK 和 tools/ilspycmd 下校验通过的 ILSpyCmd 9.1.0.7988。新工作进程使用 System.Reflection.Metadata 和 ICSharpCode.Decompiler，不通过 Assembly.Load 运行被分析 DLL。对外部文件仍应使用隔离环境。自动分析不会把第三方程序集导入 Unity。

```powershell
# 在 D:\RCE 运行，指定配对的旧案例和真正含逻辑的程序集
python tool.py reconstruct residual --case out\mixed-run --managed out\multi-r3\managed\GameCode.dll --replay out\r4\replayed --out out\review-new

# 只有托管 DLL 时也可以单独导出 IL 和语义证据
python tool.py reconstruct residual --managed C:\samples\GameCode.dll --out out\managed-new
```

--case 需要同一组 plan、analyze、generate、verify、advanced 历史清单与原文件。程序验证已记录的哈希，不因工具修订号更新就覆盖旧数据。没有独立重编译目录时可省略 --replay，此时只标记 token_and_signature_only。--replay 比对现有重编译目录，命令本身不编译外部 DLL。其来源仍需独立确认。不要把 Il2CppDumper 的 DummyDll 当作真实程序集。

| 文件 | 内容 |
|---|---|
| residual.json、methods/ | 原生地址、文件偏移、方法身份、CFG、逐项 IL 与托管反编译结果 |
| managed/lowered.cs | 尽量保留显式迭代器和异步状态机的 C# |
| managed/readable.cs | 允许反编译器折叠高层结构的阅读版。与 lowered.cs 二选一，不能同时加入工程 |
| managed/metadata.json | MVID、签名、方法 IL、异常处理区域与事件 |
| managed/semantics.json | 泛型调用实参、等待器协议、同步调用、可能的读改写与清理路径 |
| reconstruction/native-semantics.json | 原生 analyze 阶段的共享表示、调用点、同步与潜在交错线索。仅覆盖所选方法 |

## 五类复杂行为

1. **对象图**。高级分析新增 heap 类型。按对象 ID 迭代遍历，不递归展开所有路径；同一 ID 共享相同模拟地址。投影只为目标代码真正访问的节点和标量建立内存。使用 root、nodes 和 cases 描述样本。nodes 中每项有 type 与 refs。cases 中的 args 指定参数，values 按对象 ID 和字段名给初值。测试见 tests/reconstruction/heap_vectors.py。每项图预算为 65,536 个节点，每对象模拟页 4 KiB，单表达式最多 32 个活动输入。支持直线寻址和已知别名。无法证明的空引用、多分支指针合并、写屏障以及任意堆循环会阻断自动提升，完整遍历循环可从真实 IL 恢复。
2. **自定义等待器**。从 IL 中串联 GetAwaiter、IsCompleted、OnCompleted 或 UnsafeOnCompleted、GetResult、SetResult 和 SetException。对照同步完成、挂起、取消、恢复时抛错和清理阶段再次抛错，记录顺序与最终 Task 状态。未模拟所有运行时调度器。
3. **复杂共享泛型**。区分声明类型参数、方法参数和共享执行体，保留嵌套泛型、引用和值类型、泛型静态字段及受约束的接口调用。共享 object 入口只表示机器码复用，不能由单个 RVA 唯一反推 T。需要结合调用点和 IL MethodSpec。
4. **多线程**。记录 Interlocked、Monitor、volatile 和可能交错的字段读写。样本用屏障强制多个线程读到相同旧值，再同时写回，确保丢失更新可以复现。保留原始竞争行为，不把行为一致误解为已修复竞争。静态提示不是通用数据竞争证明。
5. **异常清理**。保留 try、handler、filter 的 IL 偏移和长度，以及 leave、endfilter、endfinally、throw、rethrow、Dispose 等事件。覆盖嵌套 finally、异常过滤器、重复 Dispose、锁内异常、取消和清理异常覆盖原异常。真实托管异常表缺失时不能凭 ARM64 控制流保证完整恢复。

## 复测

```powershell
$unity = 'C:\Program Files\Unity 2021.3.45f2\Editor\Unity.exe'
$ndk = "$env:LOCALAPPDATA\Android\Sdk\ndk\27.2.12479018"
python tool.py selftest -v
python tests\reconstruction\heap_vectors.py --out out\heap-inputs.json
python tool.py reconstruct plan --case out\heap-case --binary out\stress2-r4\registered.so --symbols out\stress2-r4\recovered\script.json --metadata out\stress2-r4\data\Metadata\global-metadata.dat --identity out\stress2-r4\recovered\recovery-status.json --assembly GameCode --limit 160
python tool.py reconstruct analyze --case out\heap-case
python tool.py reconstruct advanced --case out\heap-case --suite out\heap-inputs.json
python tests\reconstruction\verify_residual.py --unity $unity --fixture out\multi-r3 --stress out\stress2-r4 --case out\mixed-run --replay out\r4\replayed --out out\proof-new
python tests\reconstruction\verify_editor.py --unity $unity --results out\proof-new
```

上述 analyze 命令对未支持的非整型方法返回部分完成码 3，可继续独立验证 heap。验证程序只接受本项目已登记摘要的自制夹具，不能拿任意陌生 DLL 或生成代码直接执行。新压力样本可使用 build_fixture.py --stress 与 register_fixture.py 生成。原始两组测试代码位于 Advanced.cs 和 Stress.cs。自制 ELF 含注册表，但未链接完整 Unity Player。测试环境仅使用 Unity 2021.3.45f2。
