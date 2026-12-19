# piiscan

离线、低误报的代码隐私信息扫描器（中国 PII 优先）。核心零第三方依赖，扫描过程不联网；自带命令行与 tkinter 图形界面。

> 版本 1.0.0。仓库内所有演示数据均为合成值。

## 它解决什么问题

- 测试 fixtures、示例数据、文档里混进了**真实**手机号、身份证号、银行卡号、邮箱；
- 用 AI 写代码时，把对话或日志里的真实数据带进了仓库；
- 文档、notebook、报错栈里泄露了带用户名的本机路径；
- 既想拦住**新增**泄露，又不想被存量命中淹没。

它只做一件事：**把真实 PII 和合成占位数据区分开**。假 PII（比如测试里的 `13800138000`、`example.com`）默认降级，不打扰你；校验位通过且成批出现的真实数据会被突出报告。

## 特性

- **检测类型**：身份证号（GB 11643 校验位 + 行政区划 + 出生日期）、手机号（号段 + 字段名上下文）、银行卡号（Luhn + 首位）、邮箱、本机路径（Windows / macOS / Linux）
- **三级置信度**：高 / 中 / 低；默认只报告中、高置信度
- **误报抑制**：常见测试假号、示例证件号、占位邮箱、顺序/重复数字、测试与文档路径自动降级
- **聚集检测**：同一文件出现 ≥5 个通过校验位的身份证号或银行卡号时提升为高置信度，提示疑似真实数据导出
- **输出**：终端表格（TTY 下自动着色）、JSON；**默认脱敏**，加 `--include-raw` 才输出完整值
- **基线**：只保存带盐 SHA-256 指纹，不含明文；实现“存量忽略、新增拦截”
- **git 集成**：`--staged` 只扫暂存区，可直接用于 pre-commit
- **图形界面**：标准库 tkinter，无额外依赖（Linux 需系统包 `python3-tk`）
- **完全离线**：不联网、不上传、无遥测，也不做在线密钥/PII 验证

## 安装

需要 Python 3.9+。

```bash
cd piiscan
python -m piiscan --version        # 不安装也能直接运行
pip install -e .                   # 安装后可用 piiscan / piiscan-gui
# 发布到 PyPI 后：pip install piiscan
```

Linux 上使用图形界面需要 tkinter：

```bash
sudo apt install python3-tk        # Debian / Ubuntu
```

Windows 和 macOS 的官方 Python 安装包自带 tkinter。

## 快速开始

先进入**项目根目录**（里面能看到 `pyproject.toml`、`run.py` 和 `piiscan/` 文件夹的那一层），再执行：

```bash
python -m piiscan demo                                  # 扫描演示仓库（默认只显示中/高置信度）
python -m piiscan demo --min-confidence low             # 查看全部，包括测试假数据与低置信度路径
python -m piiscan demo --format json                    # 机器可读输出
python -m piiscan src tests --baseline .piiscan-baseline.json
```

演示输出（`python -m piiscan demo`，已省略颜色控制符）：

```text
piiscan 1.0.0 · 扫描 4 个文件

demo/README.md
  11:5  [中] 本机路径  C:\Users\c***\  · 本机路径包含用户名
demo/src/payment.py
  6:19  [高] 手机号  139****3642  · 号段格式匹配 · 字段名上下文
  7:21  [高] 身份证号  1101************33  · 校验位通过 · 字段名上下文
  8:23  [高] 银行卡号  6228********2815  · Luhn 校验通过 · 字段名上下文
  9:19  [高] 邮箱地址  z***@company.cn  · 邮箱格式匹配 · 字段名上下文
  10:25  [中] 本机路径  C:\Users\王***\  · 路径用户名疑似真实姓名
demo/tests/fixtures/export.csv
  2:16  [高] 身份证号  4403************24  · 校验位通过；位于测试/示例路径，置信度降级；同文件聚集命中（共 5 处）
  2:35  [中] 邮箱地址  l***@corp-mail.cn  · 邮箱格式匹配；位于测试/示例路径，置信度降级
  3:16  [高] 身份证号  3101************18  · 校验位通过；位于测试/示例路径，置信度降级；同文件聚集命中（共 5 处）
  3:35  [中] 邮箱地址  w***@corp-mail.cn  · 邮箱格式匹配；位于测试/示例路径，置信度降级
  4:16  [高] 身份证号  3201************5X  · 校验位通过；位于测试/示例路径，置信度降级；同文件聚集命中（共 5 处）
  4:35  [中] 邮箱地址  z***@corp-mail.cn  · 邮箱格式匹配；位于测试/示例路径，置信度降级
  5:16  [高] 身份证号  5101************70  · 校验位通过；位于测试/示例路径，置信度降级；同文件聚集命中（共 5 处）
  5:35  [中] 邮箱地址  l***@corp-mail.cn  · 邮箱格式匹配；位于测试/示例路径，置信度降级
  6:16  [高] 身份证号  3301************1X  · 校验位通过；位于测试/示例路径，置信度降级；同文件聚集命中（共 5 处）
  6:35  [中] 邮箱地址  c***@corp-mail.cn  · 邮箱格式匹配；位于测试/示例路径，置信度降级

共 16 处命中：高 9 · 中 7 · 低 0；8 处低于当前置信度阈值未显示（--min-confidence low 可查看）
```

Windows 下请用上面的 `python -m piiscan ...`，或者等价的 `python run.py ...`（`run.py` 会自动把项目根目录加入导入路径，所以在任何目录都能正确导入包；但路径参数仍按当前目录解析，示例里的 `demo` 请在项目根目录下运行）。不要直接运行 `python piiscan\__main__.py ...`，它依赖包上下文，会因相对导入失败。`cd` 切换盘符时用 `cd /d D:\你的路径`。

```bat
cd /d d:\game\piiscan\piiscan-v0.1.0\piiscan
python -m piiscan demo
python -m piiscan --gui
```

退出码：`0` 没有需要报告的命中（或全部被基线/阈值过滤，或刚写入基线）；`1` 有命中；`2` 参数、路径或 git 错误。适合直接接入 CI。

## 图形界面（tkinter）

```bash
piiscan --gui          # 安装后
piiscan-gui            # 安装后的独立入口
python -m piiscan.gui  # 不安装直接运行
python -m piiscan --gui  # 与第一种等价，不安装也能用
python run.py --gui    # 或用根目录的便捷脚本
```

Windows 下未安装时（在项目根目录，即能看到 `pyproject.toml` 的那一层）：

```bat
cd /d d:\game\piiscan\piiscan-v0.1.0\piiscan
python -m piiscan --gui
```

也可以直接双击项目根目录的 `start_gui.bat`，或双击 `piiscan_gui.pyw`（通过 pythonw 启动，没有黑色控制台窗口）。若提示 `No module named tkinter`，说明安装 Python 时没勾选 tcl/tk 组件：重新运行 Python 安装程序 → Modify → 勾选 “tcl/tk and IDLE” 即可，不需要重装整个 Python。

界面功能：

- 选择目录或单个文件，勾选“仅扫描 git 暂存区”
- 调整展示用的最低置信度、按类型筛选结果；改变筛选不会重新扫描
- 结果表格按置信度着色：高（红）、中（黄）、低（灰）；列包括置信度、类型、文件、行号、脱敏内容、说明
- 选中一行在下方查看详情（文件、行列、脱敏内容、原因、指纹）；双击或按钮复制 `文件:行`
- “导出 JSON…” 导出当前筛选后可见的结果（脱敏）
- “写入基线…” 把当前全部命中写成带盐指纹基线（不弹明文）；若本次扫描已加载基线，会复用原盐并合并旧指纹，不会丢弃已有条目；写入后本次列表不变，**下次扫描**生效
- 扫描在后台线程执行，界面不卡顿；支持“停止”（文件之间及每 200 行检查一次取消信号）

说明：界面展示的路径相对于你选择的目录（选择文件时为该文件所在目录），与在仓库根目录运行命令行的相对路径一致，因此 GUI 写入的基线可以直接给 CLI 用（反之亦然）。基线指纹包含相对路径，换目录运行会导致匹配不上。

## 检测类型与置信度

| 类型 | 基础置信度 | 判定依据 | 降级 / 过滤 |
| --- | --- | --- | --- |
| 身份证号 `id_card` | 高 | 18 位 + ISO 7064 MOD 11-2 校验位 + 省级行政区划 + 出生日期合理 + 顺序码非 `000` | 常见示例号（如 `11010519491231002X`）降为低；位于测试/文档路径再降一级 |
| 手机号 `phone` | 中（字段名上下文时高） | 大陆号段 `1[3-9]\d{9}`，带数字边界保护，支持 `+86` 前缀 | 常见测试假号 / 全同数字 / 顺序数字降为低；测试/文档路径再降一级 |
| 银行卡号 `bank_card` | 高 | 16–19 位 + Luhn 校验 + 首位 `3/4/5/6` | 顺序/重复数字降为低；测试/文档路径再降一级 |
| 邮箱 `email` | 高 | 格式 + 合法 TLD；跳过 `noreply@`、`postmaster@` 等角色地址与 GitHub noreply | 示例域名（`example.com`、`*.test` 等）或占位用户名降为低；测试/文档路径再降一级 |
| 本机路径 `metadata` | 低或中 | `C:\Users\名字\`、`/Users/名字/`、`/home/名字/`（兼容双反斜杠转义） | 通用/CI 用户名（`runner`、`user`、`zhangsan` 等）降为低；中文用户名或其他用户名记为中；元信息不做路径降级 |

补充规则：

- **字段名上下文**：同一行出现 `phone/mobile/tel/手机/电话`、`id_card/身份证`、`bank_card/卡号`、`email/邮箱` 等字段名时，手机号升为高，其他类型在“原因”里注明。邮箱只检查邮箱以外的文本，避免域名里的 `mail` 误触发。
- **测试/示例/文档路径**：路径段或文件名命中 `tests/`、`fixtures/`、`__tests__/`、`*.test.*`、`test_*`、`docs/`、`examples/`、`README`、`*.md` 等时，PII 类命中降一级（高→中→低）。
- **聚集检测**：同一文件通过校验位的身份证号或银行卡号（排除已知假号）各自 ≥5 个时，这些命中强制提升为高置信度，并注明“同文件聚集命中”。合成数据生成器也可能触发这一条，请结合场景判断。
- 假号/占位名单（`KNOWN_FAKE_PHONES`、`GENERIC_USERNAMES` 等）集中在 `piiscan/detectors.py` 顶部，方便按团队约定修改。

## 基线工作流

```bash
# 第一次：把当前所有命中登记为存量
piiscan . --write-baseline .piiscan-baseline.json
git add .piiscan-baseline.json

# 之后：只报告新增命中
piiscan . --baseline .piiscan-baseline.json
```

- 基线文件格式：

```json
{
  "version": 1,
  "salt": "随机 16 位十六进制",
  "fingerprints": ["16 位十六进制指纹", "..."]
}
```

- 指纹 = `sha256(盐:类型:相对路径:归一化值)` 的前 16 位，**不保存明文**。
- `--write-baseline` 每次会生成新盐并**覆盖**目标文件，内容为当前全部命中；写入后本轮退出码为 `0`。（GUI 中已加载基线后再写入时会复用原盐并合并旧指纹，行为见界面说明。）
- `--baseline FILE` 文件不存在时视为空基线，不会报错。
- 局限：手机号这类低熵值的带盐哈希在本地仍可能被暴力枚举，**不要把基线文件公开发布到仓库之外**；文件重命名或移动目录会被视为新命中（指纹绑定相对路径）。

### pre-commit 示例

```yaml
repos:
  - repo: local
    hooks:
      - id: piiscan
        name: piiscan staged PII scan
        entry: piiscan --staged --baseline .piiscan-baseline.json
        language: python
        pass_filenames: false
        always_run: true
```

需要先 `pip install -e .`（或从 PyPI 安装）。`--staged` 只读取暂存区里的内容，等价于扫描 `git diff --cached` 中新增/修改的文件；在仓库根目录运行时扫描整个仓库，在子目录运行时只报告该目录下的暂存文件。

## 命令行选项

| 选项 | 说明 |
| --- | --- |
| `PATHS...` | 要扫描的文件或目录，默认当前目录 |
| `--staged` | 只扫描 git 暂存区；不能与具体路径同时使用，推荐在仓库根目录运行（子目录下只扫描该目录内的暂存文件） |
| `--format {terminal,json}` | 输出格式，默认 `terminal` |
| `--min-confidence {low,medium,high}` | 最低报告置信度，默认 `medium` |
| `--baseline FILE` | 读取基线文件，忽略已登记命中 |
| `--write-baseline [FILE]` | 把当前全部命中写入基线（默认 `.piiscan-baseline.json`，可同时配合 `--baseline` 指定目标） |
| `--exclude PATTERN` | 额外排除路径模式，可重复；含 `/` 时匹配相对当前工作目录（显示路径）的路径，否则匹配任一路径段 |
| `--max-size BYTES` | 单文件大小上限，默认 2 MiB |
| `--include-raw` | 输出完整原始值（默认脱敏，谨慎使用） |
| `--no-color` | 禁用终端颜色（也尊重 `NO_COLOR` 环境变量） |
| `--gui` | 启动 tkinter 图形界面 |
| `--version` | 显示版本 |

## 默认忽略与已知限制

**自动跳过**：内置忽略目录（`.git`、`node_modules`、`.venv`、`dist`、`build`、`__pycache__` 等）；常见二进制扩展；常见锁文件（`package-lock.json`、`poetry.lock`、`uv.lock` 等）；大于 2 MiB 的文件；前 8 KiB 含 NUL 的文件。文件编码按 `utf-8-sig → gb18030 → utf-8（替换）` 依次尝试。

**`.gitignore` 是简化实现**：只读取每个扫描根目录的 `.gitignore`，不加载子目录里的 `.gitignore`，不支持 `!` 取反；支持注释、目录模式和 `*` 通配。内置忽略目录不计入“忽略”计数。

**不检测**：姓名/地址/护照/港澳通行证（自由文本精度不足）、15 位旧身份证号、内网 IP/主机名/内部域名、PDF/图片/OCR、跨行或跨字段拼接的数据；按整行扫描，不区分注释与字符串字面量。

**不做**：git 历史扫描（v0.3）、在线验证、自动修改文件、网络请求。元信息路径不做测试路径降级（中文用户名路径即使在文档里也保持中置信度）。

**性能**：单线程、逐文件顺序扫描；GUI 在后台线程运行。超大仓库建议配合 `--exclude` 或先分目录扫描。

## 与同类工具的差异

gitleaks、detect-secrets、trufflehog 等聚焦凭据（API Key、token），基本不覆盖个人身份信息；Microsoft Presidio 面向自然语言文本和文档，不感知代码结构，对国内证件支持有限。piiscan 的切入点是：**代码仓库里的中国 PII + 校验位优先的精度 + 假数据约定与聚集检测 + 带盐基线 + 零依赖离线 + tkinter 界面**。

## 路线图

- **v0.2**：CSV/JSON/YAML/SQL 列名上下文、`.ipynb`、姓名/地址的强上下文规则、内网 IP/主机名等元信息、HTML 报告、规则外置 YAML
- **v0.3**：`--fix` 用 Faker（zh_CN）生成校验位也合法的合成数据并输出 diff、git 历史扫描、SARIF 输出、更多证件类型
- **之后**：插件式规则、可选的国际 PII（SSN、护照等）

## 开发与测试

```bash
pip install -e ".[dev]"
python -m pytest -q
```

项目结构：

```text
piiscan/
├── piiscan/
│   ├── cli.py          # 命令行入口
│   ├── gui.py          # tkinter 图形界面
│   ├── scanner.py      # 遍历、路径降级、聚集检测、基线过滤
│   ├── detectors.py    # 正则、校验、假号与上下文规则
│   ├── validators.py   # 校验位、归一化、脱敏
│   ├── baseline.py     # 带盐指纹基线
│   ├── report.py       # 终端 / JSON 输出
│   └── models.py
├── tests/              # pytest：校验器、检测器、扫描器、CLI
├── demo/               # 可直接运行的演示仓库（全部为合成数据）
├── run.py              # 便捷启动脚本：python run.py ... 等价于 python -m piiscan ...
├── pyproject.toml
├── LICENSE             # MIT
└── README.md
```

## 许可证

MIT，见 `LICENSE`。
