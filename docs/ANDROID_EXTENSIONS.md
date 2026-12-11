# RCE · Android Unity 分析与工程修复

在 D:\RCE 下运行。以下为本次新增的七项功能，测试只使用 Unity 2021.3.45f2。所有分析都在本地执行，仅选择已获授权的样本。

## 首次准备

```powershell
python tool.py unity-project --install
python -m pip install --require-hashes --only-binary=:all: --no-deps -r requirements-managed.txt --target tools/managed-python
python -m pip install "capstone>=5,<6" pycryptodome
```

本机已具备以上依赖。普通工程导出不要求安装 Capstone、dnfile 或 pycryptodome。按设备选包需要 Java，IL2CPP 类型恢复需要 .NET。使用新输出目录，以免旧结果污染检查。

## 1. 第三方工具校验

AssetRipper、bundletool、Il2CppDumper、Ghidra、JDK 与 ILSpy 的自动下载使用固定 SHA-256。Il2CppInspector 自定义下载需要 --inspector-sha256。Frida Server 自动读取官方 release 摘要，旧版本若缺摘要需通过 --sha256 提供独立确认的值。先校验归档再解压或安装，下载错误不能发布成新缓存。

static/trusted.py 对其管理的 ZIP 工具缓存复核文件清单与摘要。旧的 Ghidra、JDK 和 Dumper 缓存若缺 .verified.json，请先移到备份目录再运行。自选工具路径、PATH 上已有程序和本地缓存的初始信任由操作者负责。摘要核对不能代替发布者签名和运行隔离。

## 2. AAB 与按设备选择分包

```powershell
python tool.py static --apk C:\samples\game.aab --device-spec phone.json --unity-project --out out\phone
python tool.py collect --input C:\samples\game.apks --device-spec phone.json --output out\selection
```

phone.json 样例

```json
{"supportedAbis":["arm64-v8a","armeabi-v7a"],"supportedLocales":["zh-CN"],"screenDensity":480,"sdkVersion":34}
```

使用 [Google bundletool](https://developer.android.com/tools/bundletool) 1.18.3。AAB 先构建 APK Set，指定规格再取匹配分包。APKS 设备选择要求有效的 toc.pb。无规格 AAB 使用 universal 模式，可能不含按需交付的资源包。无规格 APKS 使用旧的合并逻辑。XAPK 不按文件名猜测设备。首次会下载验证过的 JAR。生成的是离线检查副本，无需正式签名密钥。

查看 package-manifest.json 或 rebuild.json 中的 selections，包含设备条件、源文件哈希与选择结果。同名 AndroidManifest.xml、resources.arsc 和签名文件优先保留首份，其他资源冲突记入 conflicts。合并视图不提供 Android 资源表重链接。

## 3. Addressables 依赖与缺包检查

```powershell
python tool.py unity-project --input C:\samples\game.apk --asset-cache C:\samples\cached-bundles --out out\assets
```

--asset-cache 可以重复传入。导出模式会把缓存一同交给 AssetRipper，已有工程修复模式只对账。addressables.json 展开常见 JSON 目录的内部 ID 前缀、位置表和依赖桶，记录直接与传递依赖。dependent_assets 中的 bundle_indices 索引到 bundles 数组。状态 matched、ambiguous、missing 分别表示唯一候选、同名冲突、缺失。路径开头 0 为主输入，后续数字按 --asset-cache 顺序编号。

候选先按名称和路径定位，再按可用的 Bundle 大小、UnityFS CRC 和构建版本标识核对。Addressables 2.2.2 的 v2 二进制目录支持本地读取；其他不兼容布局会标记为未解析。没有目录时该维度不参与评分。逐项结果和实测矩阵见 [工程验收](UNITY_PROJECT.md#工程验收和兼容矩阵)。

## 4. Android ARM64 IL2CPP 逻辑

```powershell
python tool.py static --apk C:\samples\game.apk --logic --filter 'Player\$\$' --limit 40 --out out\logic-run
python tool.py logic --binary C:\samples\libil2cpp.so --symbols C:\samples\script.json --filter 'Player\$\$' --limit 40 --out out\methods
```

--logic 隐含 --recover。输入必须是配套的 Android ARM64 ELF 和 Il2CppDumper 地址表。程序沿可达指令恢复基本块、条件分支、直接调用、尾调用、局部算术、部分元数据引用及返回寄存器表达式。逻辑报告以 logic.json 和 logic.txt 输出。独立命令 --window 限制单个方法字节数，默认 16384。--native 可链接已有 Ghidra 或 IDA 输出目录，也可在静态命令组合 --logic --decompile。

寄存器级结果保留汇编与地址。间接跳转、泛型共享、符号缺失及超出边界的路径仍需检查。不会将推断的表达式写作原始 C# 方法体。

## 5. C# 与预制体自动补绑

```powershell
python tool.py unity-project --repair --input C:\samples\ExportedProject --scripts C:\samples\Scripts --script-map bindings-map.json --out out\fixed
```

--repair 复制 Assets、Packages、ProjectSettings 到新目录。省略 --repair 时可在从 APK 导出的同一次运行中传入 --scripts、--script-map。扫描 Unity 文本场景、预制体及 .asset 的 MonoBehaviour 记录。匹配顺序为对象路径与 ID、旧 GUID、m_EditorClassIdentifier。只在能唯一定位候选时修改缺失引用，已存在的 GUID 引用默认保留。修改前在 binding-backup 留存原文件，bindings.json 记录处理结果。

可选映射文件示例，键为相对路径加井号和对象 ID，或旧脚本 GUID，值为程序集限定名、完整类型名或已索引的脚本路径。

```json
{
  "Assets/GameObject/Sample.prefab#11477001": "HotUpdate::Demo.Pilot",
  "0123456789abcdef0123456789abcdef": "Assembly-CSharp::Demo.Score"
}
```

C# 索引采用保守文本规则，支持与文件同名且直接继承 MonoBehaviour 或 ScriptableObject 的常见类。复杂继承、生成代码、二进制场景或缺失类型线索需要人工复核。--scripts 复制 .cs 及其 GUID，不复制完整的编译环境。务必使用可信源码，避免把占位源码与真实程序集重复加入工程。

## 6. 热更 DLL 整合

```powershell
python tool.py unity-project --input C:\samples\game.apk --hotfix C:\samples\HotUpdate --scripts C:\samples\Scripts --out out\combined
python tool.py unity-project --repair --input C:\samples\ExportedProject --hotfix C:\samples\HotUpdate.dll --out out\hot
```

显式提供可信 DLL 或目录，支持 .dll 和 .dll.bytes。静态读取托管类型、引用和程序集名，检查同名冲突、占位程序集、重复 GUID 与缺失依赖。写入 Assets/RCERecovered/Plugins，用类型计算 Unity 脚本 fileID 并参加补绑。未经解密的字节、原生库、冲突版本不直接载入。热更框架初始化、HybridCLR 元数据加载及运行时注入仍由原项目负责。命令本身不运行 DLL，Unity 打开工程后可能执行代码。

## 7. 工程完整性评分

查看 integrity.html、integrity.json 和 project.sha256。评分按以下五项的通过比例加权计算，仅对有样本的维度归一化。

| 维度 | 权重 | 计算对象 |
|---|---:|---|
| 资源元数据 | 20 | 资源是否存在对应 .meta |
| GUID 唯一性 | 10 | 唯一 GUID 的冲突情况 |
| 外部引用 | 25 | 常见 YAML 的非内置 GUID 能否在 Assets 中解析 |
| 脚本引用 | 25 | 扫描到的脚本引用能否保留或补绑 |
| Addressables | 20 | 可识别的目录包是否有唯一候选 |

例如 100 分且参与权重 55，表示当前可评估的三项全部通过，另外两项没有评分依据。请同时查看警告、缺失列表和 Unity 实测结果。分数不代表源码恢复率、编译成功率或可玩性。project.sha256 保存导出时 Assets、Packages 与 ProjectSettings 的文件哈希。

## 本机实测

- 39 项离线测试通过，包括错误摘要拒绝、缓存篡改、同名脚本拒绝、缺包、传递依赖、局部控制流、评分和原工程不变。
- Android 自建 AAB 实际选出了两组不同分包，分别为 ARM64 / 中文 / xxhdpi 和 x86_64 / 法语 / hdpi。另测了 universal 与原生 APKS。
- Unity 2021.3.45f2 完成场景和预制体往返验证。第二个自制样例修复 C#、DLL 各一条引用，Unity 读回两项序列化值 98，热更方法返回 99。
- 依赖样例检查三个包，命中两个并标出一个缺包。ARM64 用 Android NDK 编译的小型 ELF 和手工对应符号表验证，未验证真实商业 IL2CPP 游戏或真机动态链路。未进行跨版本 Unity 测试。
