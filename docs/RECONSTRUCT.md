# RCE 方法重建 · 可执行版本

适用范围是自有或获授权的 Android ARM64 IL2CPP 构建。本版将设计稿的主流程实现为 `tool.py reconstruct`，继续保留原有命令。输入来自文件，默认不连接设备、不运行游戏、不调用模型、不写原 Unity 工程。代码执行仅限固定语法的整型表达式和受限原生模拟。处理不可信文件时仍应使用可销毁、断网的环境。子进程和超时不构成系统沙箱。

## 一次运行

从 D:\RCE 执行。需要 Python 3.10+、.NET 10 SDK（使用 SDK 内的 Roslyn）、Capstone 5、Unicorn 2。签名审核需要 PyCryptodome。Ghidra、Cpp2IL、ILSpy 和 Unity 编辑器按需使用。输出写到案例下的 reconstruction 子目录。

```powershell
python tool.py reconstruct --help
python tool.py selftest -v

# 新 APK。选取 GameCode 内的目标方法，默认不触发回填
python tool.py static --apk C:\samples\game.apk --out out\game --reconstruct --assembly GameCode --limit 50

# 已有 static --recover 的输出。先检查范围和未解决原因
python tool.py reconstruct run --case out\game --assembly GameCode --limit 50 --resume
```

没有冻结用例时最多到独立编译。参数 --suite 指向自己准备的输入向量，不提供预期答案。按逻辑方法 ID 的 methods 条目优先于 by_arity。train 和 holdout 不能有重复向量。每个方法最多 4096 组输入，完整通过必须有两个分区，所有已知分支需覆盖。用例仅供验证器读取，生成器不使用样本的原 C# 或测试答案。下例只演示一元函数。

```json
{"by_arity":{"1":{"train":[[-1],[0],[1]],"holdout":[[10],[-2147483648],[2147483647]]}}}
```

## 分阶段运行与证据

```powershell
python tool.py reconstruct plan --case out\game --assembly GameCode --filter 'Rewards\$\$' --suite suite.json --public-key reviewer-public.pem
python tool.py reconstruct analyze --case out\game --resume
python tool.py reconstruct generate --case out\game --ai off --resume
python tool.py reconstruct verify --case out\game --resume
python tool.py reconstruct report --case out\game
```

### 配对与范围

默认寻找 extracted/lib/arm64-v8a/libil2cpp.so、extracted/assets/bin/Data/Managed/Metadata/global-metadata.dat、recovered/script.json 与 recovered/recovery-status.json。也可用 --binary、--metadata、--symbols、--identity 分别指定。独立身份清单用 binary、metadata、symbols 三个键保存对应的 SHA-256。它用于防止文件错配，真实性取决于建档时可信的输入来源。旧版恢复结果缺少符号摘要时需重新恢复，不能直接试装。

先通过已配对的标准 v31 元数据查找程序集、方法 token、参数及静态标记，另有 v29 布局分支。无法解析时保留符号中明确给出的身份；缺项保持未知。相同入口地址的不同方法单列，不为未确认共享上下文的方法自动生成目标实现。物理入口数统计整个符号表，方法覆盖分母按选定程序集内可识别的逻辑方法计算。被剥离且没有符号的方法没有计入，不能据此推断原工程规模。

### 分析与生成

- case.sqlite 索引方法、物理实现、调用、证据及阶段记录。build.json 固定输入指纹，methods.jsonl 是方法清单。原始输入保留在原路径，每次读取检查摘要。阶段产物在 *.stage.json 登记，--resume 核对版本、上游及输出摘要。当前按阶段复用，改测试集可复用原生分析及编译，但必须重新验证。不要并发操作同一案例。
- evidence/ 保存指令、可达基本块、SSA 值、类型、选择合并、表达式来源以及阻塞原因。适用静态 Int32 返回和 0–6 个 Int32 参数的有限子集。遇到别名冲突、未知跳转、循环、对象读写、递归、非整数 ABI 或超预算时停止自动提升。没有用默认值补缺。
- candidates/ 保存独立 C#、编译状态和证据地址。自有 .NET 工作进程先限制语法，再由 Roslyn 生成和编译。编译环境为 SDK 的基础类型引用，不能代表 Unity 全项目编译通过。
- verification.json 保存 Unicorn 执行原始字节与候选的逐输入对照、路径、失败反例和错误变体。只映射允许的可执行代码，写内存或超出可解释范围即不可比。条件选择还检查布尔探针两侧。当前使用输出翻转变体检查测试是否能发现明显错误，未实现全面变异测试。
- report.html 可展开查看 C# 和对照用例，report.json 给出范围与分母。0 是该阶段完成，3 表示有阻塞或部分完成，2 表示输入、工具或证据错误。个别方法无法还原时仍会输出其余结果。

### 可选工具

```powershell
python tool.py reconstruct cpp2il --install --binary game.so --metadata global-metadata.dat --unity-version 2021.3.45f2 --assembly GameCode --out out\isil
python static\decompile_native.py --binary game.so --symbols script.json --filter 'Rewards\$\$' --limit 20 --output out\ghidra
python tool.py reconstruct run --case out\game --ghidra out\ghidra\observations.json --cpp2il out\isil\observations.json --managed GameCode.dll --suite suite.json
```

Cpp2IL 使用固定摘要的 2022.1.0-pre-release.21，先探测输出能力，保存 ISIL 和原始诊断。Ghidra 先从 ELF 文件偏移定位实际装载地址并核验入口字节，再导出伪 C、P-code 和原生原型线索。--java-home 可以选择可信本地 JDK。工具线索与原始字节冲突时暂停相应方法。可分别建案比较工具；禁止把两次不同配置的结果合并成一份“全工具一致”的结论。

--managed 读取额外 DLL 的元数据、MVID、token 和 IL 摘要。对非占位 DLL 调用 ILSpy，源码单独存储。它不充当独立行为答案；跨构建程序集不得仅凭同名就当作原实现。只分析 DLL 可继续用 decompile-managed。

--ai local --model 已安装的模型名 --ai-limit 5 使用本机 127.0.0.1:11434 的生成接口。默认 off。只发送受限表达式，模型候选须通过语法检查、编译和对照，单独统计，不自动替代确定性结果。没有默认云端回退。模型不能修改原始用例、修改审批条件或直接回填。该接口不提供操作系统隔离，请仅连接可信的本地服务。

## 审核与试装

在 plan 阶段指定受信任的 Ed25519 公钥。私钥由审核人外部保管。mapping.json 的键是 methods.jsonl 中的完整逻辑方法 ID，值是现有工程中以 Assets/ 开头的 C# 相对路径，例如 `{"<method_id>":"Assets/Game/Rewards.cs"}`。要求命名空间、程序集、类型、方法名及参数匹配。只替换静态 int 方法的 NotImplementedException 占位体，已有实现、无法判断所属程序集的 asmref、复杂条件编译与歧义目标均不覆盖。

```powershell
python tool.py reconstruct integrate --case out\game --project D:\Baseline --mapping mapping.json --dry-run
# 审核人检查 integration-plan.json、变更文件和用例后，在独立可信环境执行
python tool.py reconstruct sign --key reviewer-private.pem --reviewer Reviewer --challenge <审核摘要> --out approval.json
python tool.py reconstruct integrate --case out\game --project D:\Baseline --mapping mapping.json --approval approval.json --out D:\Trial
python tool.py reconstruct rollback --trial D:\Trial --out D:\Restored
```

dry-run 允许只缺签名时成功完成预览，记录仍标记为 blocked。正式试装复核证据、候选、工程、签名和有效期。签名默认一小时。试装包在新目录原子发布，包含 Project、originals、trial.json 与 rollback.json。回滚恢复到另一个新目录，不删除试装目录。如果 Unity 已修改原文件，回滚命令会拒绝覆盖，应保留变动并使用未动过的源工程。任何来自其他人的案例目录都不能直接当作可信证据。

## 可重复的单版本验收

```powershell
$unity = 'C:\Program Files\Unity 2021.3.45f2\Editor\Unity.exe'
$ndk = "$env:LOCALAPPDATA\Android\Sdk\ndk\27.2.12479018"
python tests\reconstruction\build_fixture.py --unity $unity --ndk $ndk --out out\fixture
python tests\reconstruction\register_fixture.py --unity $unity --ndk $ndk --fixture out\fixture
python tests\reconstruction\roundtrip.py --fixture out\fixture --registered --out out\accept --unity $unity
```

此回归专用于仓库内自制的 Rewards 样本。测试私钥临时生成且只签署新建的测试占位工程。不要把陌生样本作为该脚本的输入。97 个生成单元被编译到带注册表的 ARM64 静态分析样本，Unity Player 运行库未链接完整，不能安装到手机。最终使用 Unity 编辑器在独立副本对照原始 C#。该测试不授权真实游戏试装。

## 高级方法扩展

对象字段、双引用别名、虚表分派、泛型选择、迭代器和多次 Task.Yield 已通过独立的 advanced 阶段实现限定模式，详见 [高级方法及 Cpp2IL 地址对齐](ADVANCED_RECONSTRUCTION.md)。高级结果不直接参与基础方法的签名试装。

## 保留了真实托管 DLL 的构建

可使用 [剩余方法恢复](RESIDUAL.md) 读取原始 IL 和异常表，并在有配对的原生构建时回查方法身份。下面的限制针对基础整型路径。

## 当前边界

本版不恢复任意 C# 方法，不支持状态方法的完整内存 SSA、异常区、协程、复杂泛型、虚调用、网络或服务端语义。未实现任意项目的自动 Unity 启动、通用程序集重定位、细粒度递归依赖失效以及系统级不可信代码沙箱。通用试装明确停在副本，不把静态评分、独立编译或测试样本通过等同于整款游戏可运行。
