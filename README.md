# DLLInject

C# 编写的 Windows DLL 注入器，提供 WinForms 界面和命令行（CLI）两种入口，支持五种注入方式。

## 功能

- UI：进程名或 PID 输入、DLL 选择/拖放、注入方式下拉框、右键注入按钮卸载。
- CLI：`--cli` 免 UI 启动，可指定 PID/进程名、DLL 路径和注入方式。
- 注入方式下拉框（`inject_method_combo_box`）不可编辑，默认选中第一项“远程线程注入”，选择结果会记住。
- 进程输入框既支持进程名（可带或不带 `.exe`），也支持纯数字 PID；纯数字一律按 PID 解析。
- 同名进程有多个时取 PID 最小的那个，需要精确指定时请用 PID / `--pid`。
- 这五种方式均不写注册表。

## 五种注入方式

| UI 显示名 | CLI 别名 | 实现概要 |
|---|---|---|
| 远程线程注入 | `remote`、`0` | `VirtualAllocEx` 写入 UTF-16 DLL 路径 → `CreateRemoteThread` 调用目标进程内的 `LoadLibraryW` → 等待线程退出并检查返回值 |
| APC 注入 | `apc`、`1` | 向目标进程线程排队 APC，APC 例程为 `LoadLibraryW`、参数为 DLL 路径。优先用 `NtQueueApcThreadEx` + `QUEUE_USER_APC_SPECIAL_USER_APC`（不要求线程处于 alertable 等待）；系统不支持时退回 `QueueUserAPC`（要求 alertable 等待） |
| 线程劫持 | `hijack`、`2` | 挂起一个目标线程，保存原始 `CONTEXT`，把 RIP 指向目标进程内的注入桩、RSP 指向新栈、RCX 指向 DLL 路径；恢复线程执行 `LoadLibraryW`，注入桩写完成标志后自旋；注入器发现标志后再次挂起线程、恢复原始上下文并继续运行 |
| Section 映射 | `section`、`3` | `NtCreateSection` 创建页文件支持的 section，本地与目标各 `NtMapViewOfSection` 一个视图，把 DLL 路径直接写入本地视图，再用远程线程调用 `LoadLibraryW(目标视图地址)`。传递路径不使用 `VirtualAllocEx` / `WriteProcessMemory` |
| SetWindowsHookEx | `hook`、`4` | 在有顶层窗口的目标线程上安装 `WH_GETMESSAGE` / `WH_CALLWNDPROC` 钩子，系统会把钩子 DLL 映射进目标进程；发送 `WM_NULL` 驱动消息循环触发了钩子 |

`--method` 也可以直接写上表的中文显示名、`0`-`4` 或别名；不写时默认 `remote`。

### SetWindowsHookEx 的 DLL 要求

这个方式只实现了注入器一侧。目标 DLL 必须导出钩子过程，且与目标进程位数一致。注入器按以下顺序寻找导出：

| 导出名 | 钩子类型 |
|---|---|
| `GetMsgProc` / `GetMsgProcW` / `GetMsgProcA` | `WH_GETMESSAGE` |
| `CallWndProc` / `CallWndProcW` / `CallWndProcA` | `WH_CALLWNDPROC` |
| `HookProc` / `GetMessageProc` | `WH_GETMESSAGE` |

C 导出示例：

```c
extern "C" __declspec(dllexport) LRESULT CALLBACK GetMsgProc(int nCode, WPARAM wParam, LPARAM lParam)
{
    return CallNextHookEx(NULL, nCode, wParam, lParam);
}
```

注意：

- 目标必须有 GUI 消息循环（有顶层窗口的线程）。控制台/后台服务等没有消息循环的进程不适用。
- 注入器需要用 `LoadLibraryEx` 在自己的进程里先加载目标 DLL 才能取到钩子过程地址，因此 **DllMain 会在注入器进程和目标进程各执行一次**，DLL 的 `DllMain` 要能容忍这一点。
- 钩子必须由注入器进程保持安装：UI 模式下注入器本来就一直运行；CLI 使用 `hook` 时默认在成功后保持等待，按 `Ctrl+C` 退出。注入器退出后系统会移除钩子，目标进程中的钩子 DLL 通常也会随之卸载。`--no-wait` 可让 CLI 注入成功后立刻退出（仅适合 DLL 已经自行启动独立工作线程等场景）。

### 各方式的限制

- 注入器与目标进程位数必须一致。本项目的 Release 构建为 x64；32 位目标会用 32 位注入器。线程劫持的 `CONTEXT` 布局当前只支持 x64 注入器。
- APC 注入：Special User APC 受系统版本支持情况影响；否则需目标有处于 alertable 等待的线程。目标线程若一直在不可唤醒的内核等待中，可能等不到 APC 执行。超时后路径内存会保留，避免尚未执行的 APC 读到已释放内存。
- 线程劫持：依次尝试最多 5 个线程（每个等待 2 秒），跳过原本已挂起的线程。若所有线程都卡在不会返回用户态的等待里会失败；失败时保留已申请的远程内存。
- Section 映射底层用 `NtCreateSection` / `NtMapViewOfSection` 这些未文档化 API，用远程线程作为执行触发器。
- 远程卸载（右键“注入”按钮）仍是原来的 `FreeLibrary` 远程线程逻辑。`SetWindowsHookEx` 方式下钩子仍在使用该 DLL 时不要用右键卸载：请直接退出注入器，让系统先移除钩子。
- 目标若是 UWP 程序（主模块位于 `WindowsApps`），和原实现一样会尝试给 DLL 添加 `ALL APPLICATION PACKAGES` 访问权限。

## 界面使用

1. 在进程输入框填进程名（例如 `Minecraft.Windows` 或 `notepad.exe`）或 PID（纯数字）。
2. 选择 DLL（也可以拖放到 DLL 文本框）。
3. 在下拉框选择注入方式（默认 `远程线程注入`）。
4. 点击“注入”。注入方式与进程输入框内容会被记住，下次启动自动恢复。

配置仍写在原来的位置：程序目录存在 `config.ini` 时用 `config.ini` 的 `[Main]` 段，否则写到 `%TEMP%\config.ini` 并以程序路径为段名。新增的键是 `InjectMethod`。

## CLI

`DLLInject.exe` 现在是控制台子系统程序：带命令行选项启动时直接走 CLI、不创建窗口；无参数启动仍打开 UI（会自动脱离启动时附带的控制台窗口）。

```powershell
# 默认方式（远程线程注入）
DLLInject.exe --cli --pid 1234 --dll C:\path\payload.dll

# 按进程名、指定 APC 注入
DLLInject.exe --cli --name notepad --dll C:\path\payload.dll --method apc

# 位置参数写法：<PID或进程名> <DLL路径> [注入方式]
DLLInject.exe --cli notepad.exe C:\path\payload.dll hijack

# SetWindowsHookEx：成功后保持进程存活以维持钩子，按 Ctrl+C 退出
DLLInject.exe --cli --name notepad --dll C:\path\hook.dll --method hook

DLLInject.exe --help
```

选项：

| 选项 | 说明 |
|---|---|
| `--pid, -p <PID>` | 按 PID 指定目标，与 `--name` 二选一 |
| `--name, -n <名称>` | 按进程名指定目标；也接受 `notepad.exe` 这种带扩展名的写法。传入纯数字时按 PID 处理 |
| `--dll, -d <路径>` | 要注入的 DLL 路径 |
| `--method, -m <方式>` | 可选，默认 `remote`；可写中文名、`0`-`4` 或别名 |
| `--no-wait` | 仅 `hook`：成功后立即退出（钩子及目标中的钩子 DLL 通常会被卸载） |
| `--cli` | 显式进入 CLI 模式（有 `-` 开头的选项时会自动进入） |
| `--help, -h` | 显示帮助 |

退出码：`0` 成功；`1` 注入失败；`2` 参数错误（含 DLL 文件不存在）；`3` 未找到目标进程。

> PowerShell 5.1 中若把输出重定向到文件，请用 `Get-Content -Encoding utf8` 读取（CLI 输出为 UTF-8）。

## 构建

```powershell
dotnet build DLLInject.sln -c Release
```

Release 输出在 `DLLInject\bin\Release\net9.0-windows7.0\DLLInject.exe`。
