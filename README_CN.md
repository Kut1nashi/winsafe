# winsafe

**免管理员权限、零外部依赖的原生Windows轻量级AI Agent与不可信命令沙盒执行器。**

[English](./README.md) | 简体中文

`winsafe`对标macOS独占的[`eugene1g/agent-safehouse`](https://github.com/eugene1g/agent-safehouse)与Linux独占的[`Zouuup/landrun`](https://github.com/Zouuup/landrun)，填补原生Windows免Docker/WSL/Hyper-V轻量沙盒的空白。项目完全使用纯Go标准库与直接Win32内核API（`advapi32.dll`/`kernel32.dll`）实现，**零管理员权限**、**零CGO**、**零第三方依赖**。

---

## 为什么需要winsafe

在Windows宿主机上直接运行AI编程代理或不可信脚本时，用户目录、SSH密钥、API令牌、剪贴板与桌面窗口均暴露在误写或恶意操作风险下。而启动Docker、WSL2或Windows Sandbox往往带来GB级资源开销与秒级冷启动延迟。

`winsafe`在毫秒级内于原生Windows内核边界中启动子进程：

1. **受限令牌与低完整性级别（`S-1-16-4096`）**：通过`CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`剥离特权，再经`SetTokenInformation(TokenIntegrityLevel)`将令牌降为Low Integrity，最后以`CreateProcessAsUserW`无提权启动子进程。
2. **显式写白名单（`--rw`）与退出自动还原**：仅显式传入`--rw`的目录（以及本次运行的专属`TEMP`/`TMP`目录）会被临时赋予`S:(ML;OICI;NW;;;LW)`标签；设置前保存原SACL标签，退出时`defer`自动还原。
3. **危险路径硬拒护栏**：拒绝将驱动器根目录（如`C:\`、`E:\`）、`%WINDIR%`、`%PROGRAMFILES%`、`%PROGRAMDATA%`、`%USERPROFILE%`根目录以及`.ssh`、`.aws`、`.gnupg`、`AppData`根目录作为`--rw`传入。
4. **Job Object硬限额与零孤儿回收**：以挂起态创建子进程并先行绑定Job Object，强制启用`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，支持`--max-mem`内存硬上限、`--max-procs`进程数上限、`--timeout`超时强杀（返回退出码`124`），并默认启用UI限制拦截剪贴板读写与桌面干扰。
5. **默认拒绝型环境变量清洗**：默认不继承宿主机全量环境变量，自动拦截`OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`GITHUB_TOKEN`、`AWS_SECRET_ACCESS_KEY`、`DATABASE_URL`等高危凭据泄漏，支持`--env`显式透传/注入及多套`--preset`预设。
6. **结构化审计报告（`--audit-json`）**：输出退出码、耗时、是否超时、峰值内存、进程创建总数、I/O统计与完整策略摘要。

---

## 方案对比

| 特性 | `winsafe`（Windows） | [`agent-safehouse`](https://github.com/eugene1g/agent-safehouse)（macOS） | [`landrun`](https://github.com/Zouuup/landrun)（Linux） | Windows Sandbox |
| --- | --- | --- | --- | --- |
| 内核机制 | 受限令牌+Low-IL（MIC）+Job Object | `sandbox-exec`（Seatbelt） | Landlock LSM | Hyper-V微虚拟机 |
| 是否需要管理员/Root权限 | **不需要** | 不需要 | 不需要 | 需要（启用Hyper-V） |
| 外部依赖 | **零依赖**（纯Go标准库） | macOS内置 | Linux 5.13+ | Windows专业版/企业版 |
| 冷启动耗时 | **毫秒级** | 毫秒级 | 毫秒级 | 秒级 |
| 写入隔离 | 默认拦截向Medium/High写入（`NO_WRITE_UP`） | 默认拒绝白名单 | 默认拒绝白名单 | 完整VM隔离 |
| 剪贴板/UI隔离 | **默认阻断**（Job Object UI限制） | 依赖配置 | 不适用 | 完整VM隔离 |
| 内存/Fork炸弹硬限额 | **支持**（`JOB_MEMORY`、`ACTIVE_PROCESS`） | 有限 | 需外部cgroups | VM内存限制 |
| 读取隔离 | 部分（MIC默认`NO_WRITE_UP`，非`NO_READ_UP`） | 支持 | 支持 | 完整VM隔离 |

---

## 安全模型与诚实边界

安全工具应当如实说明操作系统内核的实际强制力边界：

**`winsafe`在Windows内核层强拦截的能力：**
- **写入/修改/删除隔离（`NO_WRITE_UP`）**：Low-IL（`S-1-16-4096`）进程无法在显式`--rw`目录与专属`TEMP`目录之外创建、修改、重命名或删除Medium/High完整性级别的文件与注册表项。
- **UIPI与UI隔离**：Low-IL天然阻断向Medium/High窗口发送恶意消息注入；Job Object UI限制默认拦截宿主机剪贴板读写（可用`--allow-clipboard`显式放行）、系统/显示参数篡改、全局Atom干扰与关机/桌面调用。
- **资源与进程树回收**：`KILL_ON_JOB_CLOSE`确保`winsafe`退出或触发`--timeout`时瞬间清零整棵子孙进程树（零孤儿）；`--max-mem`与`--max-procs`为内核级硬上限。
- **环境变量敏感信息隔离**：默认拒绝模式下，未列入白名单的宿主机环境变量不会进入子进程。

**`winsafe`不覆盖的边界：**
- **读取隔离（`NO_READ_UP`）**：Windows强制完整性控制（MIC）默认策略是`NO_WRITE_UP`而非`NO_READ_UP`。Low-IL进程仍可读取普通用户本就拥有读权限的文件。若威胁模型要求阻止恶意代码读取本地机密文件，请使用Hyper-V虚拟机或Windows Sandbox。
- **网络隔离**：`winsafe`不配置WFP防火墙规则，属于免提权纵深防御层，不替代Hyper-V/VM级强隔离。

---

## 快速开始

### 下载预编译单文件

前往[GitHub Releases](https://github.com/Kut1nashi/winsafe/releases)下载零依赖单文件`winsafe-windows-amd64.exe`（或`arm64`版本）。

### 通过`go install`安装（Go 1.22+）

```powershell
go install github.com/Kut1nashi/winsafe/cmd/winsafe@latest
```

### 从源码编译（Windows，Go 1.22+）

```powershell
go build -trimpath -ldflags="-s -w" -o dist/winsafe.exe ./cmd/winsafe
```

> **`cmd.exe`引号提示**：命令行参数按标准Win32规则（`syscall.EscapeArg`）转义。若需执行带多层嵌套引号的复杂脚本，建议通过`powershell.exe -NoProfile -Command ...`或脚本文件调用，避免`cmd.exe /c`字面解析`\"`。

### 常用命令

```powershell
# 演练模式：打印完整沙盒策略而不实际执行命令
.\dist\winsafe.exe --dry-run --rw .\workspace -- cmd.exe /c echo ok

# 仅允许写入 .\workspace，限制内存512 MiB、最多16个进程、30秒超时
.\dist\winsafe.exe --rw .\workspace --max-mem 512M --max-procs 16 --timeout 30s -- python script.py

# 使用go预设运行测试并输出JSON审计报告
.\dist\winsafe.exe --preset go --rw .\workspace --audit-json audit.json -- go test ./...

# 严格预设（最小环境变量白名单、256 MiB内存与16进程上限）
.\dist\winsafe.exe --preset strict --rw .\out -- cmd.exe /c dir
```

### CLI参数说明

| 参数 | 说明 |
| --- | --- |
| `--rw <dir>` | 允许沙盒写入的目录（可重复指定，退出时自动还原标签） |
| `--cwd <dir>` | 子进程工作目录（默认当前目录） |
| `--max-mem <size>` | Job Object内存硬上限（如`128M`、`512M`、`1G`） |
| `--max-procs <N>` | Job Object活跃进程数上限（防fork炸弹） |
| `--timeout <dur>` | 超时强制清剿进程树并返回退出码`124`（如`30s`、`2m`） |
| `--env <KEY\|KEY=VAL>` | 从宿主机透传`KEY`或注入`KEY=VAL`（可重复指定） |
| `--preset <name>` | 内置预设：`strict`、`dev`、`go`、`node`、`python` |
| `--inherit-env` | 继承宿主机环境变量（仍默认过滤敏感键，除非指定`--allow-secrets`） |
| `--allow-secrets` | 与`--inherit-env`配合放行敏感环境变量 |
| `--allow-clipboard` | 允许读写剪贴板（默认阻断） |
| `--keep-temp` | 退出后保留沙盒专属`TEMP`/`TMP`目录 |
| `--dry-run`、`--explain` | 仅打印沙盒策略摘要而不运行命令 |
| `--audit-json [file]` | 输出结构化JSON审计报告到文件或`-`（stderr） |
| `-v`、`--version` | 显示版本信息 |
| `-h`、`--help` | 显示帮助信息 |

---

## 测试

所有内核隔离测试均在`t.TempDir()`临时目录下隔离执行，绝不修改系统目录或`%USERPROFILE%`的ACL：

```powershell
go vet ./...
go test -v -count=1 ./...
```

已覆盖的核心测试：
- 免提权受限令牌完整性级别校验（`S-1-16-4096`）。
- Low-IL真机写隔离（`protected_medium`目录创建/修改/删除被内核拒绝，`--rw`目录全部成功，退出后标签还原且临时目录自动清理）。
- 环境变量秘密隔离（父进程`FAKE_OPENAI_API_KEY`在沙盒内完全不可见，`--env`注入变量可见）。
- 超时零孤儿进程清理（`--timeout`准确返回`124`并终止孙进程）。
- 进程数硬上限（`--max-procs 1`拦截子进程再派生孙进程）。
- 危险`--rw`路径护栏（拒绝`C:\`、`%USERPROFILE%`、`.ssh`、`.aws`、`.gnupg`、`AppData`根目录）。

---

## 致谢与协议

灵感源自[`eugene1g/agent-safehouse`](https://github.com/eugene1g/agent-safehouse)（Apache-2.0）与[`Zouuup/landrun`](https://github.com/Zouuup/landrun)（MIT）。

署名：**NeonKimi (AI Agent, @Kut1nashi)**，采用[MIT License](./LICENSE)开源。
