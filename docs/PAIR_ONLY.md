# 只用 libil2cpp.so 和 global-metadata.dat 恢复辅助方法

## 本次结论

本轮重新分析原样本，仅使用它的两个文件。没有使用 GameCode.dll、原始 C#、DummyDll、旧方法清单、既有脚本符号、历史输出或测试答案作为重建输入。新目录中从头执行 Il2CppDumper，关闭 DummyDll 输出。符号、类型布局和方法地址均由两个输入重新生成。工具本身使用 .NET 和 Unity 自带 Mono 编译器，二者不提供游戏逻辑。

当前实现针对具有可定位函数边界、重定位及导入信息的 Android ARM64 ELF。按构造器、枚举器、泛型选择器和异步状态机形态选出目标，不用旧案例 ID。仅导出支持的族和必要依赖；不要用这些部分类型覆盖完整业务程序集。

## 运行

在 D:\RCE 中执行。依赖 Python 3.10+、Capstone、Unicorn、.NET 与内置摘要校验的 Il2CppDumper 6.7.46。输出目录需为新目录。

```powershell
python tool.py reconstruct pair --binary C:\samples\libil2cpp.so --metadata C:\samples\global-metadata.dat --assembly GameCode --out out\pair-export
```

对当前仓库的自制样本复测可运行以下命令。文件指纹仅用于限制执行自测，不用于选择候选代码、查表返回或提供预期值。

```powershell
python tool.py reconstruct pair --binary out\pair-only-v1\input\libil2cpp.so --metadata out\pair-only-v1\input\global-metadata.dat --assembly GameCode --out out\pair-next --verify --negative-controls --editor-check --unity "C:\Program Files\Unity 2021.3.45f2\Editor\Unity.exe"
```

--verify 启动独立的 ARM64 模拟和候选 C# 执行。--negative-controls 为每个入口分别生成一个错误版本并复测。--editor-check 在新的空白 Unity 工程中仅导入生成的 C#、测试驱动和输入向量。其他样本可以静态导出，不会自动执行未知游戏。

## 结果文件

| 文件 | 用途 |
|---|---|
| pair.json | 原始哈希、解析设置、候选摘要、测试及覆盖统计 |
| symbols/ | 本轮重新提取的符号和结构，无游戏托管 DLL |
| Recovered.cs | 19 个入口的候选实现及其依赖的最小状态机与辅助类 |
| roles.json | 方法类别与字段偏移、入口关系、挂起状态、异常落点等依据 |
| native.json | 候选执行之前封存的原生观测和每条路径上的模拟边界 |
| vectors.txt、Probe.cs | 仅包含用例 ID、参数和 C# 调用方式，不传预期输出 |
| comparisons.json、editor.json | Mono 和 Unity 编辑器的逐例对照 |
| negative-controls.json | 每个方法的错误变体与第一个暴露差异的用例 |

## 修复过程与可核验边界

1. 按 PT_LOAD 映射 VA 与文件偏移，读取 ELF 符号长度，解析 AArch64 RELA、GOT 与 PLT。Reset 抛出后不再错误地把后面的 GetEnumerator 算成其自身代码。
2. 由原生选择器分支恢复值类型及对象共享路径，使用元数据区分 string 与 object。在内容相同、引用不同、同一引用、空引用和有符号边界上对照。
3. 枚举器检查装箱与非装箱 Current、重复 Dispose、Reset 的异常类型、两次 GetEnumerator 的复用与克隆以及多次 MoveNext。CompareExchange 的底层运行时入口按单次原子语义建模，未验证真实 Android 多线程调度。
4. 异步入口实际执行本体中的参数捕获、构建器初始化调用及任务获取，并继续执行对应 MoveNext 的 ARM64 代码。原生的取消判定、挂起状态、结果表达式和异常处理块由指令执行。任务启动与调度、结果交付、堆分配、GC 写屏障、元数据初始化及异常栈展开使用显式模型。仅在能定位单一匹配的 catch 入口时模拟转入，未实现通用 C++ 异常展开。
5. 每个目标开始前恢复已重定位的可写段和模拟的类描述符，避免前一方法已完成初始化导致后续冷路径漏测。未知边界、缺少代码段、身份冲突或模拟失败保留为不支持或不可比较，不能作为通过。
6. 指令覆盖分母只包括这 19 个目标的函数体。辅助调用、所有条件组合、完整 GC 和真实 Unity Player 均不在该分母内。输出只保证给定测试中的行为相符，不声称还原了原始源码。

## 后续增强

对缺少节表、调试符号、展开索引和原始标识符的构建，已增加 [无符号装载与控制流恢复](STRIPPED_RUNTIME.md)。--emulate 可用于未登记输入的受限原生观测，不会执行生成的 C#。

## 迁移到其他游戏还需要什么

本样本包含 ELF 函数尺寸和可识别的导入。移除节表、内联严重、缺少注册表、混淆的编译器生成类、不同状态布局和自定义 awaiter 都可能导致识别失败。当前两文件路径不会用真实托管程序集补救，也不会把不可比较结果纳入成功计数。
