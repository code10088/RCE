# RCE · 无符号装载与控制流恢复

本功能用于自有或已获授权的 Android ARM64 样本。游戏分析输入仍为同一构建的 libil2cpp.so 和 global-metadata.dat。分析器不需要原游戏的托管 DLL、源文件或历史地址表。测试样本的构建脚本和分析入口分开，原始对照结果在每次重建完成后才用于交叉核对。

## 直接使用

在 D:\RCE 下执行。请把 GameCode 换为实际程序集名。每次指定新输出目录。

```powershell
python tool.py reconstruct pair --binary D:\sample\libil2cpp.so --metadata D:\sample\global-metadata.dat --assembly GameCode --emulate --out out\probe
```

pair 处理已有识别器支持的构造、枚举、异步和泛型包装方法族。--emulate 用 Unicorn 记录可达路径和建模边界，不在主机执行第三方候选。省略时只做静态分析。--verify、--negative-controls 和 --editor-check 供仓库登记的自制样本回归使用。未知输入即使能静态识别，也不能据此自动执行其代码。

```powershell
# Windows x64 首次安装可选求解器，本机已安装
python -m pip install --only-binary=:all: --no-deps --require-hashes -r requirements-solver.txt --target tools/solver

# 两文件方式自动派生符号和摘要
python tool.py reconstruct run --case out\flow --binary D:\sample\libil2cpp.so --metadata D:\sample\global-metadata.dat --assembly GameCode --symbolic --limit 20 --suite suite.json
# 从 APK 开始
python tool.py static --apk D:\sample\game.apk --reconstruct --assembly GameCode --symbolic --limit 20 --suite suite.json --out out\apk
```

--symbolic 适合纯整数叶函数。可以配合 --filter 按当前符号名称缩小范围。请根据目标方法准备独立输入，格式见 [重建手册](RECONSTRUCT.md)。未提供 --suite 时不做行为对照。返回码 3 表示至少部分方法受阻。对间接跳转、复杂内存和无法证明的条件，请先读 evidence 下的具体原因。

## 机制与证据

1. **装载**。优先通过程序头和 PT_LOAD 映射文件偏移。读取 PT_DYNAMIC 的动态符号、字符串和重定位。支持 ELF64 RELA、Android APS2 格式的 RELA、RELR 位图。通过 AArch64 跳板指令实际访问的 GOT 槽匹配导入名，不依赖节名和 PLT 顺序。模型使用链接期地址执行。
2. **函数边界**。先核对可用的函数符号和 GNU EH 入口，缺失索引时扫描只读段内成链且关联有效 CIE 的 FDE。两者都缺失时，仅把同一可执行段内、对齐、受长度限制且末尾呈终止指令特征的相邻地址范围列为暂定。短匿名运行时辅助函数另需验证内部跳转。互相冲突的边界不自动采用。
3. **角色识别**。根据接口、槽位、调用、字段类型、写入偏移、当前值读取和类型元数据引用关联状态机与入口。编译器生成名消失时，仍可为受支持的字段恢复语义角色。native-map.json 保留原标识、推断别名、证据和边界来源。推断名称不代表原名称。
4. **运行时**。从类初始化调用前的取值和分支推断初始化标志偏移。检查异常对象及其继承关系，不再把所有捕获都当作匹配。核对任务挂起与继续的先后顺序，记录分配、写屏障、类初始化、异常转入及原子操作。没有完整模拟内存回收器、真实线程调度、C++ 全栈展开或 Unity Player。
5. **控制流**。Z3 以 32 位位向量分析受支持的寄存器运算。仅在路径条件不可满足时排除分支，保留证明记录；在路径上证明等价才折叠混合布尔算术。对可界定的常量及双目标间接跳转进行分支枚举。可重复访问分发器，状态预算为每方法 2048 步、单地址 64 次、最多 64 条返回路径，并限制求解时间。超时、越界、未识别的调用与内存写入都保留为阻塞。求解结论只对所建模的指令语义有效。
6. **复核**。检查 reconstruction/evidence 下的 ir.symbolic。discarded 是特定路径下排除的边，未必是全局不可达地址。indirect 记录候选目标，rewrites 记录等价改写。verification.json 比对原始 ARM64 字节的 Unicorn 结果与 Roslyn 编译后的 C#，并保留未通过样例。样本一致不证明所有输入等价。

## 可重复验收

以下回归使用已有的仓库自制测试材料 out/multi-r3/o 和 out/pair-only-v1/input。它们仅用于制造独立样本。每个分析进程只使用指定的一对游戏文件。

```powershell
$ndk="$env:LOCALAPPDATA\Android\Sdk\ndk\27.2.12479018"
$unity="C:\Program Files\Unity 2021.3.45f2\Editor\Unity.exe"
python tests\reconstruction\stripped_fixture.py --ndk $ndk --out out\variants-new
python tests\reconstruction\flow_fixture.py --ndk $ndk --out out\flow-new
python tests\reconstruction\stripped_roundtrip.py --variants out\variants-new --flow out\flow-new --unity $unity --out out\matrix-new --editor-check
python tool.py selftest -v
```

已登记的变体仅用于限制编辑器和主机执行。摘要变化时需要单独审查新的自制样本；静态分析和 --emulate 不依赖该清单。测试构建使用 Unity 2021.3.45f2 和 NDK 27.2.12479018。测试 ELF 为含注册表的离线样本，不是能安装到手机的 APK。

## 如何解释本次实测

矩阵包括原始基线、普通 strip、隐藏导出、移除节表、无展开索引并改名、连展开记录也移除并改名、隐藏导出及节表并加入名称混淆和控制流变换。第六组与第七组的干扰因素不同。7 组各测相同的 19 个入口和 431 组向量，按 token 与参数对齐，不能累计成 133 个独立方法。另有 20 个纯整数方法，其中 4 个接受专门的控制流或算术变换，使用 219 个输入。两批测试互不替代。

改名样本更新了 9 个类型、45 个方法、51 个参数和 23 个字段的元数据名称。框架名称、接口结构、基本元数据布局、注册信息和必要动态导入仍可用。控制流例子覆盖不透明条件、分发循环、间接跳转、混合布尔算术。尚不能泛化到加密元数据、自定义字节码虚拟机、动态解密代码、运行时自修改、完整框架重命名和任意复杂控制流。遇到此类输入不得把猜测当成已验证的方法。
