# Android ARM64 · 对象与状态机重建

本扩展只分析自有或已获授权的构建。基础命令和签名试装流程见 [方法重建手册](RECONSTRUCT.md)。本次增加独立的高级分析阶段，保留原生证据、自动发现的用例、具名 C# 类型和单独的验证结论。

## 深层对象图与剩余方法

新增 heap 分析和 residual 托管恢复路径。下文 graph 的双引用规则仍保留为兼容模式。需要多级引用、环、共享节点、自定义等待器、共享泛型、同步行为和异常清理时请参见 [剩余方法与复杂行为](RESIDUAL.md)。

## 使用

```powershell
cd D:\RCE
# 已知当前样本的 Il2CppClass.vtable 偏移时可传入该数值
python tool.py static --apk D:\Samples\game.apk --out out\game --reconstruct --assembly GameCode --limit 100 --advanced

# 对已恢复的案例单独运行
python tool.py reconstruct plan --case out\game --assembly GameCode --limit 100
python tool.py reconstruct advanced --case out\game
python tool.py reconstruct report --case out\game
```

用实际程序集名替换 GameCode。高级阶段读取同一构建的 libil2cpp.so、global-metadata.dat、script.json、dump.cs 和 recovery-status.json。独立文件路径可由 plan 的 --binary、--metadata、--symbols 和 --identity 指定。dump.cs 默认在 script.json 旁，另可使用 advanced --dump 指定。新恢复任务会记录 dump_sha256。旧清单如缺少此项，仍会核查类型索引和方法地址，但不能据此证明 dump.cs 全文来源。

省略高级用例时，从本次选中的方法发现可支持的形态。需要虚分派时传入该目标经过确认的 --vtable-offset。测试样本的 0x138 来自本地 Unity 2021.3.45f2 的 ARM64 头文件布局，其他构建请重新核实。无法确认时只列候选或跳过。不能根据一个间接跳转猜测唯一实现。

```powershell
# 自有样本的可重复场景，手动填写时先查实际布局
python tool.py reconstruct advanced --case out\game --suite tests\reconstruction\advanced.json
python tool.py reconstruct run --case out\game --assembly GameCode --limit 100 --advanced-suite tests\reconstruction\advanced.json
```

回归文件里的名称、类型、字段和虚表偏移属于自制测试样本，不能作为其他游戏的默认配置。自动生成的 advanced/suite.json 可以复制到案例外，再按实际业务修改输入和别名。--resume 仅复用摘要、工具版本和用例都相同的高级阶段。高级路径单独计数。普通 run 仍对基础整型分析无法处理的条目返回部分完成状态 3，即使某些高级分析成功。请分别阅读两个阶段的报告。

## 输入布局

| kind | 目标和输入 | 验证方式 |
|---|---|---|
| object | 实例方法全名，rows 内每行先传整型参数，再按基类到派生类的字段顺序给初值 | 观察返回值、实例字段最终状态及原生写入位置 |
| graph | scenarios 指定别名与对应行。相同别名共享一份状态，异名各有一份，按引用字段出现顺序排列 | 分开验证同一对象和不同对象的读后写、写后读 |
| virtual | 提供 vtable_offset 与 receivers，按实际类型指定输入行 | 在私有模拟内存建立虚表，验证目标槽位、执行轨迹和返回状态 |
| generic | 闭合方法名和布尔选择、两个候选值 | 分离值类型和引用类型。引用使用高位非零的 64 位测试句柄，0 表示 null |
| iterator | 生成的 MoveNext 名称，rows 对应捕获字段、Current、Dispose 标志与程序计数器 | 对照挂起、继续、终止和提前 Dispose 的状态，并产出 yield 包装器 |
| async | 生成的 MoveNext 名称 | 根据 Task.Yield、awaiter、SetResult、SetException、取消检查和状态写入给出候选。单独验证时序 |

## 输出

- reconstruction/advanced/RecoveredTransitions.cs 包含复核用状态转换及 Recovered 命名空间下的具名类、继承、虚调用、泛型和状态机包装器。
- reconstruction/advanced/transitions.json 记录每条路径的输入、原生轨迹、预期与实际返回值和字段结果、状态写入、调用证据、Roslyn 编译结果及阻塞原因。
- reconstruction/advanced/suite.json 保存用例。自动发现时 skipped 记录不具备依赖、类型或槽位条件的目标。自动发现不保证涵盖所有业务方法。
- reconstruction/report.html 展示普通方法与高级阶段，报告中的 async_candidate 只表示有结构依据的候选。本次自测的独立 Unity 轨迹另见 editor-results.json。
- 高级结果仅供复核。现有 integrate 不自动覆盖对象、泛型及状态机。不要把辅助类和原始程序集一起作为两个同名业务实现载入游戏。

## Cpp2IL 对齐规则

保留上游 Cpp2IL 原始输出。针对 ELF64 ARM64，在可执行 PT_LOAD 范围内逐条核对地址、助记符和操作数。正确文件偏移为 p_offset 加上 VA 与 p_vaddr 之差。还会在直接以 VA 作为文件偏移的位置再独立解码，以诊断错误来源。

- aligned 表示已提供的显示行与 ELF 一致。
- va_used_as_file_offset 要求至少两条连续指令，所有显示行都能由错误地址解释，且正常映射与错误映射不同。此时使用正确 ELF 字节进行重建，并保留错误显示和校正依据。
- conflict 表示有无法解释的差异、缺行、截断或证据不足。该候选继续被拦截。ISIL 中未实现或语义不足的操作不会被当作通过证明。

对仅有首指令的旧 observations.json，若相邻 raw 仍存在，plan 根据方法名、地址、托管签名、首条助记符和 ISIL 精确匹配唯一原始记录，把补齐结果保存到当前案例。若原始数据已丢失，请重新运行 reconstruct cpp2il。原文件不被覆盖。alignment.json 可查看逐条校正依据。

## 单版本回归

```powershell
$unity = 'C:\Program Files\Unity 2021.3.45f2\Editor\Unity.exe'
$ndk = "$env:LOCALAPPDATA\Android\Sdk\ndk\27.2.12479018"
python tool.py selftest -v
python tests\reconstruction\build_fixture.py --advanced --unity $unity --ndk $ndk --out out\fixture-advanced
python tests\reconstruction\register_fixture.py --unity $unity --ndk $ndk --fixture out\fixture-advanced
python tests\reconstruction\advanced_roundtrip.py --fixture out\fixture-advanced --out out\verify-advanced --unity $unity
```

末条命令仅限上两条命令生成的自有测试夹具。原始 C# 不参与候选生成，在 Unity 对照工程里才作为基准。样本是带注册表的静态分析 ELF，未链接完整 Unity Player。原生比较限制在封闭路径和合成对象上。异步使用本地可控队列，记录每次挂起与恢复后的 Task 状态、取消、异常类型及返回值。

## 适用边界

当前支持直接可识别的 Int32 和部分布尔字段、有限非空对象图、同类型双引用别名、ARM64 标准虚表尾跳、布尔选择泛型、整型迭代器，以及可识别的一次或多次 Task.Yield 与有限结果表达式。自动生成的状态辅助函数比较最终字段值，不能证明任意中间写入顺序、跨线程可见性或外部事件都等价。未建模的引用写入、复杂容器、任意接口或共享泛型上下文、任意 awaiter、线程竞争、嵌套异常清理、网络与服务端行为仍需另行验证。无法证明的结果保留为候选、结构线索或阻塞，不等同于原始源码。
