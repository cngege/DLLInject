using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using System.Threading;

namespace DLLInject.Injection
{
    public sealed class InjectionOutcome
    {
        public bool Success { get; }
        public int Pid { get; }
        public InjectionMethod Method { get; }
        public string Message { get; }

        public InjectionOutcome(bool success, int pid, InjectionMethod method, string message)
        {
            Success = success;
            Pid = pid;
            Method = method;
            Message = message;
        }
    }

    /// <summary>
    /// 五种 DLL 注入方式的实现。所有方式都要求注入器与目标进程位数一致。
    /// </summary>
    public static class InjectionEngine
    {
        private const int ModuleWaitTimeoutMs = 5000;
        private const int RemoteThreadTimeoutMs = 15000;
        private const int MaxHijackAttempts = 5;
        private const int HijackAttemptTimeoutMs = 2000;

        // x64 CONTEXT 中本实现用到的偏移（winnt.h / CONTEXT）。
        private const int CONTEXT64_SIZE = 0x4D0;
        private const int OFF_CONTEXT_FLAGS = 0x30;
        private const int OFF_RCX = 0x80;
        private const int OFF_RSP = 0x98;
        private const int OFF_RIP = 0xF8;
        private const uint CONTEXT_AMD64 = 0x00100000;
        private const uint CONTEXT_FULL_X64 = CONTEXT_AMD64 | 0x1 | 0x2 | 0x8;

        // 线程劫持时放在目标进程里的数据布局：代码在 0，flag/hModule 在 0x100，DLL 路径在 0x200。
        private const int HIJACK_FLAG_OFFSET = 0x100;
        private const int HIJACK_PATH_OFFSET = 0x200;
        private const int HIJACK_STACK_SIZE = 0x10000;
        private const int HIJACK_STACK_TOP_OFFSET = 0xF000;

        private static readonly (string Export, int HookId)[] HookCandidates =
        {
            ("GetMsgProc", NativeMethods.WH_GETMESSAGE),
            ("GetMsgProcW", NativeMethods.WH_GETMESSAGE),
            ("GetMsgProcA", NativeMethods.WH_GETMESSAGE),
            ("CallWndProc", NativeMethods.WH_CALLWNDPROC),
            ("CallWndProcW", NativeMethods.WH_CALLWNDPROC),
            ("CallWndProcA", NativeMethods.WH_CALLWNDPROC),
            ("HookProc", NativeMethods.WH_GETMESSAGE),
            ("GetMessageProc", NativeMethods.WH_GETMESSAGE),
        };

        private sealed class HookRegistration
        {
            public IntPtr HookHandle;
            public IntPtr ModuleHandle;
            public uint ThreadId;
            public int HookId;
        }

        // 钩子必须由注入器进程保持安装状态，所以成功安装的钩子保存在静态表中，不能被卸载。
        private static readonly object ActiveHooksLock = new object();
        private static readonly List<HookRegistration> ActiveHooks = new List<HookRegistration>();

        /// <summary>
        /// 解析“进程名或 PID”后注入。UI 与 CLI 都可以使用这个入口。
        /// </summary>
        public static InjectionOutcome Inject(string target, string dllPath, InjectionMethod method)
        {
            if (!ProcessResolver.TryResolve(target, out int pid, out string error))
                return new InjectionOutcome(false, 0, method, error);
            return Inject(pid, dllPath, method);
        }

        public static InjectionOutcome Inject(int pid, string dllPath, InjectionMethod method)
        {
            string fullPath;
            try
            {
                fullPath = NormalizeDllPath(dllPath);
            }
            catch (Exception ex)
            {
                return Failed(pid, method, ex.Message);
            }

            if (pid <= 0)
                return Failed(pid, method, "无效的进程 PID");
            if (!Enum.IsDefined(typeof(InjectionMethod), method))
                return Failed(pid, method, "不支持的注入方式");

            try
            {
                using (Process.GetProcessById(pid))
                {
                }
            }
            catch (ArgumentException)
            {
                return Failed(pid, method, $"未找到 PID 为 {pid} 的进程");
            }
            catch (InvalidOperationException)
            {
                return Failed(pid, method, $"未找到 PID 为 {pid} 的进程");
            }

            IntPtr hProcess = IntPtr.Zero;
            try
            {
                hProcess = NativeMethods.OpenProcess(NativeMethods.PROCESS_ALL_ACCESS, false, pid);
                if (hProcess == IntPtr.Zero)
                    return Failed(pid, method, "OpenProcess 失败：" + FormatWin32(Marshal.GetLastWin32Error()) + "。请确认权限足够，并可尝试以管理员身份运行。");

                if (!NativeMethods.IsWow64Process(hProcess, out bool targetIsWow64))
                    return Failed(pid, method, "IsWow64Process 失败：" + FormatWin32(Marshal.GetLastWin32Error()));

                if (Environment.Is64BitProcess && targetIsWow64)
                    return Failed(pid, method, "目标进程是 32 位（WOW64），当前是 64 位注入器，位数不一致。");
                if (!Environment.Is64BitProcess && !targetIsWow64 && Environment.Is64BitOperatingSystem)
                    return Failed(pid, method, "目标进程是 64 位，当前是 32 位注入器，位数不一致。");

                TryGrantUwpDllAccess(pid, fullPath);

                switch (method)
                {
                    case InjectionMethod.RemoteThread:
                        return InjectRemoteThread(hProcess, pid, fullPath);
                    case InjectionMethod.Apc:
                        return InjectApc(hProcess, pid, fullPath);
                    case InjectionMethod.ThreadHijack:
                        return InjectThreadHijack(hProcess, pid, fullPath);
                    case InjectionMethod.SectionMapping:
                        return InjectSectionMapping(hProcess, pid, fullPath);
                    case InjectionMethod.WindowsHook:
                        return InjectWindowsHook(hProcess, pid, fullPath);
                    default:
                        return Failed(pid, method, "不支持的注入方式");
                }
            }
            catch (Exception ex)
            {
                return Failed(pid, method, ex.Message);
            }
            finally
            {
                if (hProcess != IntPtr.Zero)
                    NativeMethods.CloseHandle(hProcess);
            }
        }

        private static InjectionOutcome Succeeded(int pid, InjectionMethod method)
        {
            return new InjectionOutcome(true, pid, method,
                $"找到进程|PID:{pid}|{InjectionMethods.GetDisplayName(method)}|注入成功");
        }

        private static InjectionOutcome Failed(int pid, InjectionMethod method, string message)
        {
            return new InjectionOutcome(false, pid, method, "注入失败：" + message);
        }

        private static string NormalizeDllPath(string dllPath)
        {
            if (string.IsNullOrWhiteSpace(dllPath))
                throw new ArgumentException("DLL 路径不能为空");
            string fullPath = Path.GetFullPath(dllPath.Trim().Trim('"'));
            if (!File.Exists(fullPath))
                throw new FileNotFoundException($"DLL 文件不存在：{fullPath}");
            return fullPath;
        }

        private static string FormatWin32(int error)
        {
            try
            {
                return $"0x{error:X8} ({new Win32Exception(error).Message})";
            }
            catch
            {
                return $"0x{error:X8}";
            }
        }

        private static string ErrorText()
        {
            return FormatWin32(Marshal.GetLastWin32Error());
        }

        /// <summary>
        /// 原来的注入逻辑对 UWP 目标给 DLL 添加 ALL APPLICATION PACKAGES 访问权限，这里保留该行为。
        /// </summary>
        private static void TryGrantUwpDllAccess(int pid, string dllPath)
        {
            try
            {
                using (Process process = Process.GetProcessById(pid))
                {
                    string exePath = process.MainModule.FileName;
                    if (exePath.IndexOf("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase) < 0)
                        return;

                    FileInfo fileInfo = new FileInfo(dllPath);
                    FileSecurity security = fileInfo.GetAccessControl();
                    security.AddAccessRule(new FileSystemAccessRule("ALL APPLICATION PACKAGES", FileSystemRights.FullControl, AccessControlType.Allow));
                    fileInfo.SetAccessControl(security);
                }
            }
            catch
            {
                // 权限不够或不支持时保持原样，后续 LoadLibrary 会给出明确的失败信息。
            }
        }

        // =====================================================================================
        // 1. 远程线程注入（沿用项目已有思路：VirtualAllocEx + WriteProcessMemory + CreateRemoteThread(LoadLibraryW)）
        // =====================================================================================

        private static InjectionOutcome InjectRemoteThread(IntPtr hProcess, int pid, string dllPath)
        {
            const InjectionMethod method = InjectionMethod.RemoteThread;
            IntPtr pathAddress = IntPtr.Zero;
            bool threadFinished = false;
            try
            {
                pathAddress = AllocateRemoteString(hProcess, dllPath);
                if (!TryLoadLibraryViaRemoteThread(hProcess, pid, pathAddress, RemoteThreadTimeoutMs, out threadFinished, out string error))
                    return Failed(pid, method, error);
                return Succeeded(pid, method);
            }
            catch (Exception ex)
            {
                return Failed(pid, method, ex.Message);
            }
            finally
            {
                // 只有确认远程线程已结束（LoadLibraryW 已读取完路径）后才释放参数内存。
                if (threadFinished && pathAddress != IntPtr.Zero)
                    NativeMethods.VirtualFreeEx(hProcess, pathAddress, 0, NativeMethods.MEM_RELEASE);
            }
        }

        private static bool TryLoadLibraryViaRemoteThread(IntPtr hProcess, int pid, IntPtr pathAddress, uint timeoutMs, out bool threadFinished, out string error)
        {
            threadFinished = false;
            error = null;
            IntPtr loadLibrary = GetRemoteLoadLibraryAddress(pid);
            RemoteThreadRun run = RunRemoteThread(hProcess, loadLibrary, pathAddress, timeoutMs);
            if (!run.Completed)
            {
                error = run.Error;
                return false;
            }

            threadFinished = true;
            if (run.ExitCode == 0)
            {
                error = "LoadLibraryW 返回 NULL，DLL 加载失败（请检查 DLL 位数、依赖项或 DllMain 是否返回 FALSE）。";
                return false;
            }
            return true;
        }

        private readonly struct RemoteThreadRun
        {
            public readonly bool Completed;
            public readonly uint ExitCode;
            public readonly string Error;

            public RemoteThreadRun(bool completed, uint exitCode, string error)
            {
                Completed = completed;
                ExitCode = exitCode;
                Error = error;
            }
        }

        private static RemoteThreadRun RunRemoteThread(IntPtr hProcess, IntPtr startAddress, IntPtr parameter, uint timeoutMs)
        {
            IntPtr hThread = NativeMethods.CreateRemoteThread(hProcess, IntPtr.Zero, 0, startAddress, parameter, 0, out _);
            if (hThread == IntPtr.Zero)
                return new RemoteThreadRun(false, 0, "CreateRemoteThread 失败：" + ErrorText());

            try
            {
                uint wait = NativeMethods.WaitForSingleObject(hThread, timeoutMs);
                if (wait == NativeMethods.WAIT_TIMEOUT)
                    return new RemoteThreadRun(false, 0, $"等待远程线程结束超时（{timeoutMs} ms）");
                if (wait != NativeMethods.WAIT_OBJECT_0)
                    return new RemoteThreadRun(false, 0, "WaitForSingleObject 失败：" + ErrorText());

                if (!NativeMethods.GetExitCodeThread(hThread, out uint exitCode))
                    return new RemoteThreadRun(true, 0, "GetExitCodeThread 失败：" + ErrorText());

                return new RemoteThreadRun(true, exitCode, null);
            }
            finally
            {
                NativeMethods.CloseHandle(hThread);
            }
        }

        /// <summary>
        /// 目标进程中 kernel32!LoadLibraryW 的地址。同一台机器、同位数下 DLL 的导出 RVA 相同，
        /// 用“目标 kernel32 基址 + 本地 LoadLibraryW 偏移”求出，避免假设两个进程的基址完全一致。
        /// </summary>
        private static IntPtr GetRemoteLoadLibraryAddress(int pid)
        {
            IntPtr localKernel32 = NativeMethods.GetModuleHandleW("kernel32.dll");
            if (localKernel32 == IntPtr.Zero)
                throw new InvalidOperationException("获取本地 kernel32.dll 地址失败：" + ErrorText());
            IntPtr localLoadLibrary = NativeMethods.GetProcAddress(localKernel32, "LoadLibraryW");
            if (localLoadLibrary == IntPtr.Zero)
                throw new InvalidOperationException("获取本地 LoadLibraryW 地址失败：" + ErrorText());

            IntPtr remoteKernel32 = GetRemoteModuleBase(pid, "kernel32.dll");
            if (remoteKernel32 == IntPtr.Zero)
                throw new InvalidOperationException("无法在目标进程中定位 kernel32.dll（可能位数不一致或权限不足）");

            return new IntPtr(localLoadLibrary.ToInt64() + (remoteKernel32.ToInt64() - localKernel32.ToInt64()));
        }

        private static IntPtr GetRemoteModuleBase(int pid, string moduleName)
        {
            using (Process process = Process.GetProcessById(pid))
            {
                foreach (ProcessModule module in process.Modules)
                {
                    if (string.Equals(module.ModuleName, moduleName, StringComparison.OrdinalIgnoreCase))
                        return module.BaseAddress;
                }
            }
            return IntPtr.Zero;
        }

        private static IntPtr AllocateRemoteString(IntPtr hProcess, string text)
        {
            byte[] data = Encoding.Unicode.GetBytes(text + "\0");
            IntPtr address = NativeMethods.VirtualAllocEx(hProcess, IntPtr.Zero, (nuint)data.Length,
                NativeMethods.MEM_COMMIT | NativeMethods.MEM_RESERVE, NativeMethods.PAGE_READWRITE);
            if (address == IntPtr.Zero)
                throw new InvalidOperationException("VirtualAllocEx 申请参数内存失败：" + ErrorText());

            if (!NativeMethods.WriteProcessMemory(hProcess, address, data, (nuint)data.Length, out nuint written) || written != (nuint)data.Length)
            {
                int error = Marshal.GetLastWin32Error();
                NativeMethods.VirtualFreeEx(hProcess, address, 0, NativeMethods.MEM_RELEASE);
                throw new InvalidOperationException("WriteProcessMemory 写入 DLL 路径失败：" + FormatWin32(error));
            }
            return address;
        }

        private static List<uint> GetThreadIds(int pid)
        {
            List<uint> result = new List<uint>();
            IntPtr snapshot = NativeMethods.CreateToolhelp32Snapshot(NativeMethods.TH32CS_SNAPTHREAD, 0);
            if (snapshot == IntPtr.Zero || snapshot == NativeMethods.INVALID_HANDLE_VALUE)
                throw new InvalidOperationException("CreateToolhelp32Snapshot 失败：" + ErrorText());

            try
            {
                NativeMethods.THREADENTRY32 entry = new NativeMethods.THREADENTRY32();
                entry.dwSize = (uint)Marshal.SizeOf(typeof(NativeMethods.THREADENTRY32));
                if (!NativeMethods.Thread32First(snapshot, ref entry))
                    return result;

                do
                {
                    if (entry.th32OwnerProcessID == (uint)pid)
                        result.Add(entry.th32ThreadID);
                }
                while (NativeMethods.Thread32Next(snapshot, ref entry));
            }
            finally
            {
                NativeMethods.CloseHandle(snapshot);
            }

            return result;
        }

        /// <summary>
        /// 通过模块路径判断 DLL 是否已被目标进程加载（LoadLibrary 映射后会出现在模块列表中）。
        /// </summary>
        private static bool IsModuleLoaded(int pid, string dllPath)
        {
            try
            {
                using (Process process = Process.GetProcessById(pid))
                {
                    foreach (ProcessModule module in process.Modules)
                    {
                        string fileName;
                        try
                        {
                            fileName = module.FileName;
                        }
                        catch
                        {
                            continue;
                        }

                        if (string.Equals(fileName, dllPath, StringComparison.OrdinalIgnoreCase))
                            return true;
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private static bool WaitForModuleLoaded(int pid, string dllPath, int timeoutMs)
        {
            Stopwatch stopwatch = Stopwatch.StartNew();
            while (true)
            {
                if (IsModuleLoaded(pid, dllPath))
                    return true;
                if (stopwatch.ElapsedMilliseconds >= timeoutMs)
                    return false;
                Thread.Sleep(50);
            }
        }

        // =====================================================================================
        // 2. APC 注入
        //    优先使用 NtQueueApcThreadEx + QUEUE_USER_APC_SPECIAL_USER_APC(0x1)：不要求线程处于
        //    alertable 等待；系统不支持时退回 QueueUserAPC（要求线程进入 alertable 等待）。
        // =====================================================================================

        private static InjectionOutcome InjectApc(IntPtr hProcess, int pid, string dllPath)
        {
            const InjectionMethod method = InjectionMethod.Apc;
            IntPtr pathAddress = IntPtr.Zero;
            bool canFreePath = false;

            try
            {
                pathAddress = AllocateRemoteString(hProcess, dllPath);
                bool loadedBefore = IsModuleLoaded(pid, dllPath);
                IntPtr loadLibrary = GetRemoteLoadLibraryAddress(pid);
                List<uint> threadIds = GetThreadIds(pid);
                if (threadIds.Count == 0)
                    return Failed(pid, method, "未找到目标进程的线程。");

                int specialQueued = 0;
                int lastNtStatus = 0;
                int openFailures = 0;

                foreach (uint tid in threadIds)
                {
                    IntPtr hThread = NativeMethods.OpenThread(NativeMethods.THREAD_SET_CONTEXT, false, tid);
                    if (hThread == IntPtr.Zero)
                    {
                        openFailures++;
                        continue;
                    }

                    try
                    {
                        // reserveHandle = QUEUE_USER_APC_SPECIAL_USER_APC (0x1)
                        int status = NativeMethods.NtQueueApcThreadEx(hThread, new IntPtr(1), loadLibrary, pathAddress, IntPtr.Zero, IntPtr.Zero);
                        if (status == 0)
                            specialQueued++;
                        else
                            lastNtStatus = status;
                    }
                    finally
                    {
                        NativeMethods.CloseHandle(hThread);
                    }
                }

                if (specialQueued > 0)
                {
                    // 若 DLL 原本已加载，模块列表无法体现本次引用计数增加，此时不能急于释放路径内存。
                    if (loadedBefore)
                        return Succeeded(pid, method);

                    if (WaitForModuleLoaded(pid, dllPath, ModuleWaitTimeoutMs))
                    {
                        canFreePath = true;
                        return Succeeded(pid, method);
                    }

                    return Failed(pid, method,
                        $"已通过 Special User APC 向 {specialQueued} 个线程排队，但 {ModuleWaitTimeoutMs}ms 内未观察到 DLL 加载。" +
                        "目标线程可能仍在内核等待中；可重试或改用其它注入方式。");
                }

                // Special User APC 不被系统支持（或全部排队失败）时，退回经典 APC。
                int classicQueued = 0;
                int lastWin32Error = 0;
                foreach (uint tid in threadIds)
                {
                    IntPtr hThread = NativeMethods.OpenThread(NativeMethods.THREAD_SET_CONTEXT, false, tid);
                    if (hThread == IntPtr.Zero)
                    {
                        openFailures++;
                        continue;
                    }

                    try
                    {
                        if (NativeMethods.QueueUserAPC(loadLibrary, hThread, unchecked((nuint)pathAddress.ToInt64())) != 0)
                            classicQueued++;
                        else
                            lastWin32Error = Marshal.GetLastWin32Error();
                    }
                    finally
                    {
                        NativeMethods.CloseHandle(hThread);
                    }
                }

                if (classicQueued == 0)
                {
                    return Failed(pid, method,
                        $"APC 排队失败（NtQueueApcThreadEx 最后状态 0x{lastNtStatus:X8}，QueueUserAPC 错误码 {lastWin32Error}，无法打开线程数 {openFailures}）。");
                }

                if (loadedBefore)
                    return Succeeded(pid, method);

                if (WaitForModuleLoaded(pid, dllPath, ModuleWaitTimeoutMs))
                {
                    canFreePath = true;
                    return Succeeded(pid, method);
                }

                return Failed(pid, method,
                    $"已向 {classicQueued} 个线程排队 APC，但 {ModuleWaitTimeoutMs}ms 内未观察到 DLL 加载。" +
                    "通常说明目标没有处于 alertable 等待的线程。");
            }
            catch (Exception ex)
            {
                return Failed(pid, method, ex.Message);
            }
            finally
            {
                // 超时/失败时可能有 APC 尚未执行，不能释放它还要读取的路径内存。
                if (canFreePath && pathAddress != IntPtr.Zero)
                    NativeMethods.VirtualFreeEx(hProcess, pathAddress, 0, NativeMethods.MEM_RELEASE);
            }
        }

        // =====================================================================================
        // 3. 线程劫持（x64）
        //    挂起一个正在运行/等待的目标线程 -> 把 RIP 指向目标进程内的注入桩、RSP 指向新栈、
        //    RCX 指向 DLL 路径 -> 恢复线程执行 LoadLibraryW -> 注入桩写完成标志并自旋 ->
        //    注入器发现标志后再次挂起线程、恢复原始 CONTEXT、恢复线程。
        // =====================================================================================

        private enum HijackAttemptStatus
        {
            Success,
            Skipped,
            TimedOut,
            Unavailable,
            Aborted,
        }

        private readonly struct HijackAttemptOutcome
        {
            public readonly HijackAttemptStatus Status;
            public readonly string Error;

            public HijackAttemptOutcome(HijackAttemptStatus status, string error)
            {
                Status = status;
                Error = error;
            }
        }

        private static InjectionOutcome InjectThreadHijack(IntPtr hProcess, int pid, string dllPath)
        {
            const InjectionMethod method = InjectionMethod.ThreadHijack;
            if (!Environment.Is64BitProcess)
                return Failed(pid, method, "线程劫持所用的 CONTEXT 布局仅支持 x64 注入器。");

            IntPtr remoteMemory = IntPtr.Zero;
            IntPtr remoteStack = IntPtr.Zero;
            IntPtr contextRaw = IntPtr.Zero;
            bool success = false;

            try
            {
                byte[] pathBytes = Encoding.Unicode.GetBytes(dllPath + "\0");
                int regionSize = AlignUp(HIJACK_PATH_OFFSET + pathBytes.Length, 0x1000);
                remoteMemory = NativeMethods.VirtualAllocEx(hProcess, IntPtr.Zero, (nuint)regionSize,
                    NativeMethods.MEM_COMMIT | NativeMethods.MEM_RESERVE, NativeMethods.PAGE_EXECUTE_READWRITE);
                if (remoteMemory == IntPtr.Zero)
                    throw new InvalidOperationException("VirtualAllocEx 申请注入桩内存失败：" + ErrorText());

                remoteStack = NativeMethods.VirtualAllocEx(hProcess, IntPtr.Zero, (nuint)HIJACK_STACK_SIZE,
                    NativeMethods.MEM_COMMIT | NativeMethods.MEM_RESERVE, NativeMethods.PAGE_READWRITE);
                if (remoteStack == IntPtr.Zero)
                    throw new InvalidOperationException("VirtualAllocEx 申请临时栈失败：" + ErrorText());

                IntPtr stub = remoteMemory;
                IntPtr flagAddress = IntPtr.Add(remoteMemory, HIJACK_FLAG_OFFSET);
                IntPtr pathAddress = IntPtr.Add(remoteMemory, HIJACK_PATH_OFFSET);
                IntPtr stackTop = new IntPtr(remoteStack.ToInt64() + HIJACK_STACK_TOP_OFFSET);

                IntPtr loadLibrary = GetRemoteLoadLibraryAddress(pid);
                byte[] stubBytes = BuildHijackStub(loadLibrary.ToInt64(), pathAddress.ToInt64(), flagAddress.ToInt64());

                byte[] image = new byte[regionSize];
                Array.Copy(stubBytes, 0, image, 0, stubBytes.Length);
                Array.Copy(pathBytes, 0, image, HIJACK_PATH_OFFSET, pathBytes.Length);
                WriteRemoteBytes(hProcess, remoteMemory, image, "写入线程劫持桩");

                List<uint> threadIds = GetThreadIds(pid);
                if (threadIds.Count == 0)
                    return Failed(pid, method, "未找到目标进程的线程。");

                contextRaw = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16);
                IntPtr context = new IntPtr((contextRaw.ToInt64() + 15) & ~15L);
                byte[] savedContext = new byte[CONTEXT64_SIZE];

                int tried = 0;
                string lastError = "没有可用的线程";
                foreach (uint tid in threadIds)
                {
                    if (tried >= MaxHijackAttempts)
                        break;

                    HijackAttemptOutcome attempt = AttemptThreadHijack(hProcess, tid, context, savedContext,
                        stub, pathAddress, stackTop, flagAddress, HijackAttemptTimeoutMs);

                    switch (attempt.Status)
                    {
                        case HijackAttemptStatus.Success:
                            success = true;
                            return Succeeded(pid, method);
                        case HijackAttemptStatus.Skipped:
                            continue;
                        case HijackAttemptStatus.TimedOut:
                        case HijackAttemptStatus.Unavailable:
                            tried++;
                            lastError = attempt.Error;
                            continue;
                        case HijackAttemptStatus.Aborted:
                            return Failed(pid, method, attempt.Error);
                    }
                }

                return Failed(pid, method, $"线程劫持失败（已尝试 {tried} 个线程）：{lastError}");
            }
            catch (Exception ex)
            {
                return Failed(pid, method, ex.Message);
            }
            finally
            {
                if (contextRaw != IntPtr.Zero)
                    Marshal.FreeHGlobal(contextRaw);

                // 只有成功时才能确定目标线程已恢复原始上下文、不再使用注入桩/临时栈，此时才释放。
                // 失败时保留远程内存，避免目标线程仍有引用导致访问冲突。
                if (success)
                {
                    if (remoteMemory != IntPtr.Zero)
                        NativeMethods.VirtualFreeEx(hProcess, remoteMemory, 0, NativeMethods.MEM_RELEASE);
                    if (remoteStack != IntPtr.Zero)
                        NativeMethods.VirtualFreeEx(hProcess, remoteStack, 0, NativeMethods.MEM_RELEASE);
                }
            }
        }

        private static HijackAttemptOutcome AttemptThreadHijack(IntPtr hProcess, uint tid, IntPtr context, byte[] savedContext,
            IntPtr stub, IntPtr pathAddress, IntPtr stackTop, IntPtr flagAddress, int timeoutMs)
        {
            IntPtr hThread = NativeMethods.OpenThread(NativeMethods.THREAD_ACCESS, false, tid);
            if (hThread == IntPtr.Zero)
                return new HijackAttemptOutcome(HijackAttemptStatus.Unavailable, $"打开线程 {tid} 失败：{ErrorText()}");

            bool suspended = false;
            bool contextModified = false;
            try
            {
                uint previousSuspendCount = NativeMethods.SuspendThread(hThread);
                if (previousSuspendCount == 0xFFFFFFFF)
                    return new HijackAttemptOutcome(HijackAttemptStatus.Unavailable, $"挂起线程 {tid} 失败：{ErrorText()}");
                suspended = true;

                // 线程原本就被别人挂起：恢复原挂起计数并跳过，避免破坏目标状态。
                if (previousSuspendCount > 0)
                {
                    NativeMethods.ResumeThread(hThread);
                    suspended = false;
                    return new HijackAttemptOutcome(HijackAttemptStatus.Skipped, "线程原本处于挂起状态，已跳过");
                }

                Marshal.Copy(new byte[CONTEXT64_SIZE], 0, context, CONTEXT64_SIZE);
                Marshal.WriteInt32(context, OFF_CONTEXT_FLAGS, unchecked((int)CONTEXT_FULL_X64));
                if (!NativeMethods.GetThreadContext(hThread, context))
                    return new HijackAttemptOutcome(HijackAttemptStatus.Unavailable, $"GetThreadContext(线程 {tid}) 失败：{ErrorText()}");
                Marshal.Copy(context, savedContext, 0, CONTEXT64_SIZE);

                // 构造执行 LoadLibraryW(pathAddress) 的线程上下文。
                Marshal.WriteInt64(context, OFF_RCX, pathAddress.ToInt64());
                Marshal.WriteInt64(context, OFF_RSP, stackTop.ToInt64());
                Marshal.WriteInt64(context, OFF_RIP, stub.ToInt64());
                Marshal.WriteInt32(context, OFF_CONTEXT_FLAGS, unchecked((int)CONTEXT_FULL_X64));
                if (!NativeMethods.SetThreadContext(hThread, context))
                    return new HijackAttemptOutcome(HijackAttemptStatus.Unavailable, $"SetThreadContext(线程 {tid}) 失败：{ErrorText()}");
                contextModified = true;

                byte[] zeros = new byte[16];
                if (!NativeMethods.WriteProcessMemory(hProcess, flagAddress, zeros, 16, out _))
                    return new HijackAttemptOutcome(HijackAttemptStatus.Aborted, $"重置线程劫持标志失败：{ErrorText()}");

                if (NativeMethods.ResumeThread(hThread) == 0xFFFFFFFF)
                    return new HijackAttemptOutcome(HijackAttemptStatus.Aborted, $"恢复线程 {tid} 执行注入桩失败：{ErrorText()}");
                suspended = false;

                bool signaled = WaitForHijackFlag(hProcess, flagAddress, timeoutMs, out long moduleHandle);

                // 不管是否等到标志，都要把线程恢复成劫持前的上下文。
                uint suspendResult = NativeMethods.SuspendThread(hThread);
                if (suspendResult == 0xFFFFFFFF)
                    return new HijackAttemptOutcome(HijackAttemptStatus.Aborted, $"恢复线程 {tid} 上下文时挂起失败：{ErrorText()}");
                suspended = true;

                Marshal.Copy(savedContext, 0, context, CONTEXT64_SIZE);
                if (!NativeMethods.SetThreadContext(hThread, context))
                    return new HijackAttemptOutcome(HijackAttemptStatus.Aborted, $"恢复线程 {tid} 原始上下文失败：{ErrorText()}");

                if (NativeMethods.ResumeThread(hThread) == 0xFFFFFFFF)
                    return new HijackAttemptOutcome(HijackAttemptStatus.Aborted, $"恢复线程 {tid} 运行失败：{ErrorText()}");
                suspended = false;
                contextModified = false;

                if (!signaled)
                    return new HijackAttemptOutcome(HijackAttemptStatus.TimedOut, $"线程 {tid} 在 {timeoutMs}ms 内未执行注入桩");
                if (moduleHandle == 0)
                    return new HijackAttemptOutcome(HijackAttemptStatus.Aborted, $"LoadLibraryW 在线程 {tid} 中返回 NULL：DLL 加载失败（检查 DLL 位数、依赖项或 DllMain 返回值）");

                return new HijackAttemptOutcome(HijackAttemptStatus.Success, null);
            }
            finally
            {
                if (suspended)
                {
                    // 兜底：若中途返回时线程仍挂起且上下文已被改写，先恢复原上下文，再取消本次挂起。
                    if (contextModified)
                    {
                        try
                        {
                            Marshal.Copy(savedContext, 0, context, CONTEXT64_SIZE);
                            NativeMethods.SetThreadContext(hThread, context);
                        }
                        catch
                        {
                        }
                    }
                    NativeMethods.ResumeThread(hThread);
                }
                NativeMethods.CloseHandle(hThread);
            }
        }

        private static bool WaitForHijackFlag(IntPtr hProcess, IntPtr flagAddress, int timeoutMs, out long moduleHandle)
        {
            byte[] buffer = new byte[16];
            Stopwatch stopwatch = Stopwatch.StartNew();
            while (true)
            {
                if (NativeMethods.ReadProcessMemory(hProcess, flagAddress, buffer, 16, out nuint read) && read >= 16)
                {
                    if (BitConverter.ToInt32(buffer, 0) != 0)
                    {
                        moduleHandle = BitConverter.ToInt64(buffer, 8);
                        return true;
                    }
                }

                if (stopwatch.ElapsedMilliseconds >= timeoutMs)
                {
                    moduleHandle = 0;
                    return false;
                }
                Thread.Sleep(10);
            }
        }

        /// <summary>
        /// x64 注入桩。进入时 RSP 16 字节对齐，由上下文把 RCX 设置为 DLL 路径：
        ///   mov rcx, pathAddress
        ///   mov rax, LoadLibraryW
        ///   sub rsp, 20h
        ///   call rax
        ///   mov rcx, flagAddress
        ///   mov [rcx+8], rax          ; 保存 HMODULE
        ///   mov dword ptr [rcx], 1    ; 完成标志
        ///   pause; jmp -4             ; 自旋，等待注入器恢复原上下文
        /// </summary>
        private static byte[] BuildHijackStub(long loadLibraryW, long pathAddress, long flagAddress)
        {
            List<byte> code = new List<byte>(64);

            void MovImm64(byte opcode, long value)
            {
                code.Add(0x48);
                code.Add(opcode);
                code.AddRange(BitConverter.GetBytes(value));
            }

            MovImm64(0xB9, pathAddress);                         // mov rcx, pathAddress
            MovImm64(0xB8, loadLibraryW);                        // mov rax, LoadLibraryW
            code.AddRange(new byte[] { 0x48, 0x83, 0xEC, 0x20 }); // sub rsp, 0x20 (shadow space + 16 字节对齐)
            code.AddRange(new byte[] { 0xFF, 0xD0 });             // call rax
            MovImm64(0xB9, flagAddress);                         // mov rcx, flagAddress
            code.AddRange(new byte[] { 0x48, 0x89, 0x41, 0x08 }); // mov [rcx+8], rax
            code.AddRange(new byte[] { 0xC7, 0x01, 0x01, 0x00, 0x00, 0x00 }); // mov dword ptr [rcx], 1
            code.AddRange(new byte[] { 0xF3, 0x90 });             // pause
            code.AddRange(new byte[] { 0xEB, 0xFC });             // jmp back to pause (-4)

            return code.ToArray();
        }

        private static int AlignUp(int value, int alignment)
        {
            return (value + alignment - 1) / alignment * alignment;
        }

        private static void WriteRemoteBytes(IntPtr hProcess, IntPtr address, byte[] data, string what)
        {
            if (!NativeMethods.WriteProcessMemory(hProcess, address, data, (nuint)data.Length, out nuint written) || written != (nuint)data.Length)
                throw new InvalidOperationException($"{what}失败：{ErrorText()}");
        }

        // =====================================================================================
        // 4. Section 映射
        //    用 NtCreateSection 创建页文件支持的 section，在本地和目标的视图里共享同一份物理页，
        //    把 DLL 路径直接写进本地视图；不调用 VirtualAllocEx/WriteProcessMemory。
        //    随后用一次远程线程（LoadLibraryW(目标视图地址)）作为执行触发器。
        // =====================================================================================

        private static InjectionOutcome InjectSectionMapping(IntPtr hProcess, int pid, string dllPath)
        {
            const InjectionMethod method = InjectionMethod.SectionMapping;
            IntPtr hSection = IntPtr.Zero;
            IntPtr localView = IntPtr.Zero;
            IntPtr remoteView = IntPtr.Zero;
            bool remoteMapped = false;
            bool remoteThreadFinished = false;

            try
            {
                byte[] data = Encoding.Unicode.GetBytes(dllPath + "\0");

                // 页文件支持的 section 必须给出 MaximumSize（普通整数，内核会向上取整到页大小）。
                long maximumSize = AlignUp(data.Length, 0x1000);
                int status = NativeMethods.NtCreateSection(out hSection, NativeMethods.SECTION_ALL_ACCESS, IntPtr.Zero, ref maximumSize,
                    NativeMethods.PAGE_READWRITE, NativeMethods.SEC_COMMIT, IntPtr.Zero);
                if (status < 0)
                    return Failed(pid, method, $"NtCreateSection 失败（NTSTATUS 0x{status:X8}）");

                IntPtr localBase = IntPtr.Zero;
                IntPtr viewSize = IntPtr.Zero;
                status = NativeMethods.NtMapViewOfSection(hSection, NativeMethods.GetCurrentProcess(), ref localBase, 0, 0, IntPtr.Zero,
                    ref viewSize, NativeMethods.VIEW_UNMAP, 0, NativeMethods.PAGE_READWRITE);
                if (status < 0)
                    return Failed(pid, method, $"NtMapViewOfSection(本地) 失败（NTSTATUS 0x{status:X8}）");
                localView = localBase;

                Marshal.Copy(data, 0, localView, data.Length);

                IntPtr remoteBase = IntPtr.Zero;
                IntPtr remoteSize = IntPtr.Zero;
                status = NativeMethods.NtMapViewOfSection(hSection, hProcess, ref remoteBase, 0, 0, IntPtr.Zero,
                    ref remoteSize, NativeMethods.VIEW_UNMAP, 0, NativeMethods.PAGE_READWRITE);
                if (status < 0)
                    return Failed(pid, method, $"NtMapViewOfSection(目标) 失败（NTSTATUS 0x{status:X8}）");
                remoteView = remoteBase;
                remoteMapped = true;

                if (!TryLoadLibraryViaRemoteThread(hProcess, pid, remoteView, RemoteThreadTimeoutMs, out remoteThreadFinished, out string error))
                    return Failed(pid, method, error);

                return Succeeded(pid, method);
            }
            catch (Exception ex)
            {
                return Failed(pid, method, ex.Message);
            }
            finally
            {
                if (remoteMapped && remoteThreadFinished && remoteView != IntPtr.Zero)
                    NativeMethods.NtUnmapViewOfSection(hProcess, remoteView);
                if (localView != IntPtr.Zero)
                    NativeMethods.NtUnmapViewOfSection(NativeMethods.GetCurrentProcess(), localView);
                if (hSection != IntPtr.Zero)
                    NativeMethods.CloseHandle(hSection);
            }
        }

        // =====================================================================================
        // 5. SetWindowsHookEx（注入器部分）
        //    在注入器进程中 LoadLibraryEx 目标 DLL，取到导出的钩子过程地址后，
        //    对目标进程有顶层窗口的线程调用 SetWindowsHookEx(WH_GETMESSAGE/WH_CALLWNDPROC)。
        //    系统会把钩子 DLL 映射到目标进程；发送 WM_NULL 驱动消息循环触发钩子回调。
        //    DLL 必须导出约定的钩子过程：GetMsgProc / CallWndProc / HookProc 等（见 HookCandidates）。
        //    钩子必须由注入器进程保持安装，所以成功安装的钩子不会被卸载。
        // =====================================================================================

        private static InjectionOutcome InjectWindowsHook(IntPtr hProcess, int pid, string dllPath)
        {
            const InjectionMethod method = InjectionMethod.WindowsHook;

            List<uint> threadIds = new List<uint>();
            List<IntPtr> windows = new List<IntPtr>();
            NativeMethods.EnumWindowsProc callback = (hWnd, lParam) =>
            {
                uint tid = NativeMethods.GetWindowThreadProcessId(hWnd, out uint windowPid);
                if (windowPid == (uint)pid && tid != 0)
                {
                    if (!threadIds.Contains(tid))
                        threadIds.Add(tid);
                    windows.Add(hWnd);
                }
                return true;
            };
            NativeMethods.EnumWindows(callback, IntPtr.Zero);
            GC.KeepAlive(callback);

            if (threadIds.Count == 0)
                return Failed(pid, method, "目标进程没有顶层窗口/消息循环，无法使用 SetWindowsHookEx；该方式要求目标有 GUI 消息循环。");

            IntPtr hModule = IntPtr.Zero;
            List<HookRegistration> installed = new List<HookRegistration>();

            try
            {
                hModule = NativeMethods.LoadLibraryExW(dllPath, IntPtr.Zero, NativeMethods.LOAD_WITH_ALTERED_SEARCH_PATH);
                if (hModule == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    string hint = error == 193 ? "（DLL 位数与注入器不一致）" : "";
                    return Failed(pid, method, $"在注入器中 LoadLibraryEx 目标 DLL 失败：{FormatWin32(error)}{hint}");
                }

                string chosenExport = null;
                int hookId = 0;
                IntPtr hookProc = IntPtr.Zero;
                foreach ((string export, int id) in HookCandidates)
                {
                    IntPtr proc = NativeMethods.GetProcAddress(hModule, export);
                    if (proc != IntPtr.Zero)
                    {
                        chosenExport = export;
                        hookId = id;
                        hookProc = proc;
                        break;
                    }
                }

                if (hookProc == IntPtr.Zero)
                {
                    return Failed(pid, method,
                        "DLL 没有导出钩子过程。SetWindowsHookEx 方式要求 DLL 导出 GetMsgProc 或 CallWndProc（或其他受支持的钩子过程名，见 README）。");
                }

                int lastError = 0;
                foreach (uint tid in threadIds)
                {
                    IntPtr hHook = NativeMethods.SetWindowsHookExW(hookId, hookProc, hModule, tid);
                    if (hHook == IntPtr.Zero)
                    {
                        lastError = Marshal.GetLastWin32Error();
                        continue;
                    }

                    installed.Add(new HookRegistration
                    {
                        HookHandle = hHook,
                        ModuleHandle = hModule,
                        ThreadId = tid,
                        HookId = hookId,
                    });
                }

                if (installed.Count == 0)
                    return Failed(pid, method, $"SetWindowsHookEx 安装失败：{FormatWin32(lastError)}");

                // 触发 target 线程从消息队列取消息，使 WH_GETMESSAGE 钩子被调用；同时也用 SendMessage
                // 触发需要窗口消息的钩子过程。消息内容本身无所谓。
                foreach (HookRegistration registration in installed)
                    NativeMethods.PostThreadMessageW(registration.ThreadId, NativeMethods.WM_NULL, IntPtr.Zero, IntPtr.Zero);

                foreach (IntPtr hWnd in windows)
                    NativeMethods.SendMessageTimeoutW(hWnd, NativeMethods.WM_NULL, IntPtr.Zero, IntPtr.Zero,
                        NativeMethods.SMTO_ABORTIFHUNG, 100, out _);

                if (WaitForModuleLoaded(pid, dllPath, ModuleWaitTimeoutMs))
                {
                    lock (ActiveHooksLock)
                    {
                        ActiveHooks.AddRange(installed);
                    }
                    return Succeeded(pid, method);
                }

                return Failed(pid, method,
                    $"已安装 {installed.Count} 个钩子（导出 {chosenExport}），但未观察到目标进程加载 DLL。" +
                    "目标可能没有继续处理消息，或其消息队列不在当前桌面。");
            }
            catch (Exception ex)
            {
                return Failed(pid, method, ex.Message);
            }
            finally
            {
                // 失败时撤销本轮尝试安装的钩子并卸载注入器中的 DLL；成功时钩子保留。
                if (installed.Count == 0 || !ActiveHooks.Contains(installed[0]))
                {
                    foreach (HookRegistration registration in installed)
                        NativeMethods.UnhookWindowsHookEx(registration.HookHandle);
                    if (hModule != IntPtr.Zero)
                        NativeMethods.FreeLibrary(hModule);
                }
            }
        }
    }
}
