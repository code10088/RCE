# Android Unity 工程自动重建

在仓库根目录用 Python 3.9+ 执行。导出使用独立的 [AssetRipper 2.0.0](https://github.com/AssetRipper/AssetRipper/releases/tag/2.0.0) 进程，不依赖 Frida 或 Unity 编辑器。仅处理自有或获授权的 Android 数据。

## 使用方法

```powershell
# 首次安装。Windows x64 下载官方压缩包，校验 SHA-256 后解压到被 Git 忽略的工具目录
python tool.py unity-project --install

# 单包或多个本地文件。重复 --input 时先给主包，再给分包或 OBB
python tool.py unity-project --input C:\samples\base.apk --input C:\samples\split_config.arm64_v8a.apk --input C:\samples\main.obb --out out\full

# 使用已有 collect 结果，或直接指定包含 Unity 数据的文件夹
python tool.py unity-project --input out\case\package --out out\from-collect

# APK、APKS、XAPK 先审计再重建。可选 --recover 另外生成 IL2CPP 声明
python tool.py static --apk C:\samples\game.xapk --unity-project --out out\audit

# 设备模式收集 pm path 返回的所有 APK 后重建，需使用实际序列号和应用标识
python tool.py static --device SERIAL --package com.example.game --unity-project --out out\device
```

已安装其他路径的工具时传 `--asset-ripper C:\tools\AssetRipper.GUI.Free.exe`。兼容基准为 2.0.0 的 HTTP 接口。默认超时 900 秒，独立命令使用 `--timeout`，静态命令使用 `--unity-timeout`。引擎启动临时回环端口，结束后关闭该进程。运行时保留足够的临时盘、输出盘空间。每次指定新目录或空目录。

## 输出和验收

独立命令在输出根目录写入下列文件，静态命令使用其下的 `unity/` 子目录。

- `export/ExportedProject/` 是 Unity 工程根目录。按 `ProjectSettings/ProjectVersion.txt` 选择编辑器版本，先在隔离副本上审查 `Assets` 中的脚本、原生插件和 `Packages/manifest.json`。导出命令不会启动 Unity，编辑器在导入时可能执行工程代码。
- `rebuild.json` 列出引擎摘要、输入文件哈希、分包冲突、场景、按扩展名统计的资源、脚本和插件、缺少的 .meta、重复 GUID、未解析 GUID 以及空脚本引用。目录输入只记路径，已有 collect 结果另保留采集清单。
- `engine.log` 保留导入导出诊断。独立命令的退出码 0 表示导出，有警告时为 `exported_with_warnings`，2 表示失败。静态命令再将阶段退出码和导出状态写入 `workflow.json`。若后续 --recover 失败，可单独检查已导出的工程。
- 无场景的资源包仍可导出。GUID 检查只覆盖常见文本 YAML，包引用、内置资源和二进制序列化可能造成误报或漏报。脚本编译通过、玩法正确、真机可运行均需另测。IL2CPP 类型声明和占位 DLL 不能代替原方法体。

## 分包和资源边界

- APKS/XAPK 内优先合并 base.apk，主清单、resources.arsc 和同名签名文件保留首份，资源重名以后包为准并记录冲突。合并 APK 仅用于离线分析，未重新签名。设备命令不会抓取另存的 OBB、在线更新和外部数据。
- 普通 ZIP 形式的 OBB 可展开。非 ZIP 形式的 OBB 建议直接通过独立命令输入供引擎识别。collect 记录无法展开的文件，重建报告会提示遗漏。自定义加密、未下载的 Addressables 与缺失的依赖仍需另行提供。
- AAB 与带 toc.pb 的 APKS 可通过 --device-spec 选择变体。未指定规格的 APKS 会合并发现的所有分包。若出现资源覆盖，请指定目标设备实际使用的文件集合。任意目录模式请提供干净的游戏数据目录，避免混入旧分析输出。

## 回归验证

```powershell
python tool.py selftest -v
python tests\unity\roundtrip.py --unity "C:\Program Files\Unity 2021.3.45f2\Editor\Unity.exe" --out out\roundtrip-new
```

第二条使用已授权的 Unity 2021.3.45f2 和 Android Build Support，要求输出路径不存在。脚本只构建自有样例，生成两个 Android AssetBundle、合成分包容器，再运行静态审计和工程重建。验证脚本会打开这个自制样例的工程并检查场景、预制体、子节点坐标、网格、材质引用和文本。成功时 verify.log 中出现 RCE_VERIFY_OK。它不接受外部游戏作为编辑器验证输入。测试容器不能安装到手机。

## 进阶分析

### 工程验收和兼容矩阵

```powershell
python tool.py unity-project --input C:\samples\game.apk --out out\checked --check-editor
python tool.py unity-project --repair --input C:\samples\ExportedProject --out out\inspected --check-editor "C:\Program Files\Unity 2021.3.45f2\Editor\Unity.exe" --method-report C:\samples\case\reconstruction\report.json
```

仅对可信工程启用编辑器验收。编辑器会在临时副本中编译脚本、打开场景并检查全部对象（含未启用对象）的缺失组件。HTML 和 editor-check.json 记录实际版本、首个编译错误、逐场景结果及日志。导出本身和编辑器验收各有状态；显式请求的检查失败或缺少匹配版本时 CLI 返回非零，导出物保留。

scene-index.html 可按场景、对象路径和 Prefab 实例查组件及序列化事件。scene-index.json 同时保存 fileID、GUID、候选方法 ID 和跳过的二进制资源。方法报告由使用者选择同一构建的文件；同时使用 static 的 --unity-project 和 --reconstruct 时会在方法报告完成后更新索引。程序集、类型和方法的身份存在歧义时保留候选。

Addressables 支持紧凑 JSON 目录和 Addressables 2.2.2 的版本 2 二进制目录。addressables.json 列出候选包、预期版本、逐候选对照及受影响资源。UnityFS CRC 按解压后的数据块计算。构建哈希与可识别的缓存版本目录或文件名核对，checks 中的 null 表示该项没有证据。缺少 CRC 时仅能核对已有的版本与大小信息。其他二进制目录布局记为未解析。

同一自建 Android 场景、Prefab、网格、材质与文本的本机结果如下。

| Unity | Android Bundle 构建 | AssetRipper 2.0.0 导出 | 导出工程读回 | 已有可信工程的编辑器验收 |
|---|---|---|---|---|
| 2021.3.45f2 | 通过 | 通过 | 通过 | 通过，打开导出场景 |
| 6000.5.3f1 | 通过 | 检出 Bundle，导出为空 | 未执行 | 通过，打开源样例场景 |

使用 `python tests/unity/roundtrip.py --unity <Unity.exe> --version <精确版本> --out <新目录>` 复测。matrix.json 分别记录构建、导出和字段读回。该用例覆盖 Android 资源，不测 IL2CPP 方法行为。

参见 [Android 扩展与验收](ANDROID_EXTENSIONS.md)，了解工具摘要、设备规格、资源核对、脚本绑定、热更整合、ARM64 逻辑及工程评分。
