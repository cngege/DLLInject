using DLLInject.Injection;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace DLLInject.Cli
{
    /// <summary>
    /// 免 UI 的命令行入口。WinExe 进程在 CLI 模式下通过 AttachConsole 输出到调用者的控制台。
    /// </summary>
    internal static class CliRunner
    {
        private const int STD_OUTPUT_HANDLE = -11;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AttachConsole(int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AllocConsole();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);

        /// <summary>
        /// 无参数（或仅一个 DLL 路径）时仍走原来的 UI 逻辑；出现 "-" 开头的选项或 --cli 时走 CLI。
        /// </summary>
        public static bool IsCliInvocation(string[] args)
        {
            if (args == null || args.Length == 0)
                return false;
            return args.Any(a => a.StartsWith("-", StringComparison.Ordinal) || a.Equals("/?", StringComparison.OrdinalIgnoreCase));
        }

        public static int Run(string[] args)
        {
            try
            {
                InitializeConsole();
            }
            catch
            {
                // 控制台初始化失败不影响注入逻辑；重定向输出时仍可工作。
            }

            try
            {
                return RunCore(args);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("错误：" + ex.Message);
                return 1;
            }
        }

        private static void InitializeConsole()
        {
            // WinExe 不会自动附加到父控制台；附加后 Console.WriteLine 才能直接在 cmd/PowerShell 中看到。
            bool attached = AttachConsole(-1);
            if (!attached)
            {
                IntPtr stdout = GetStdHandle(STD_OUTPUT_HANDLE);
                if (stdout == IntPtr.Zero && !Console.IsOutputRedirected)
                    AllocConsole();
            }

            try
            {
                Console.OutputEncoding = new UTF8Encoding(false);
            }
            catch
            {
                // 没有控制台（例如仅重定向）时忽略编码设置失败。
            }
        }

        private static int RunCore(string[] args)
        {
            Dictionary<string, string> options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            List<string> positionals = new List<string>();
            bool help = false;
            bool noWait = false;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (IsOption(arg, "--cli") || IsOption(arg, "-cli"))
                    continue;

                if (IsOption(arg, "--help") || IsOption(arg, "-h") || IsOption(arg, "-?") || IsOption(arg, "/?"))
                {
                    help = true;
                    continue;
                }

                if (IsOption(arg, "--no-wait"))
                {
                    noWait = true;
                    continue;
                }

                string option = arg;
                string inlineValue = null;
                int equalsIndex = arg.IndexOf('=');
                if (equalsIndex > 0 && arg.StartsWith("-", StringComparison.Ordinal))
                {
                    option = arg.Substring(0, equalsIndex);
                    inlineValue = arg.Substring(equalsIndex + 1);
                }

                string canonical = null;
                switch (option.ToLowerInvariant())
                {
                    case "--pid":
                    case "-p":
                        canonical = "pid";
                        break;
                    case "--name":
                    case "--process":
                    case "-n":
                        canonical = "name";
                        break;
                    case "--dll":
                    case "-d":
                        canonical = "dll";
                        break;
                    case "--method":
                    case "-m":
                        canonical = "method";
                        break;
                }

                if (canonical != null)
                {
                    if (inlineValue == null)
                    {
                        if (i + 1 >= args.Length)
                            return UsageError($"选项 {option} 缺少参数值");
                        inlineValue = args[++i];
                    }
                    if (options.ContainsKey(canonical))
                        return UsageError($"选项 {option} 只能指定一次");
                    options[canonical] = inlineValue;
                    continue;
                }

                if (arg.StartsWith("-", StringComparison.Ordinal))
                    return UsageError("未知选项：" + arg);

                positionals.Add(arg);
            }

            if (help)
            {
                PrintHelp();
                return 0;
            }

            if (options.ContainsKey("pid") && options.ContainsKey("name"))
                return UsageError("--pid 与 --name 只能指定其中一个");

            options.TryGetValue("pid", out string pidOption);
            options.TryGetValue("name", out string nameOption);
            options.TryGetValue("dll", out string dllOption);
            options.TryGetValue("method", out string methodOption);

            if (pidOption != null)
            {
                string trimmed = pidOption.Trim();
                if (!trimmed.All(char.IsDigit) || !int.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed) || parsed <= 0)
                    return UsageError("--pid 必须是大于 0 的整数");
            }

            // 同时支持位置参数形式：<PID或进程名> <DLL路径> [注入方式]
            int positionalIndex = 0;
            string target = pidOption ?? nameOption;
            if (target == null && positionalIndex < positionals.Count)
                target = positionals[positionalIndex++];

            string dllPath = dllOption;
            if (dllPath == null && positionalIndex < positionals.Count)
                dllPath = positionals[positionalIndex++];

            string methodText = methodOption;
            if (methodText == null && positionalIndex < positionals.Count)
                methodText = positionals[positionalIndex++];

            if (positionalIndex < positionals.Count)
                return UsageError("多余的参数：" + positionals[positionalIndex]);

            if (string.IsNullOrWhiteSpace(target))
                return UsageError("必须通过 --pid 或 --name 指定目标进程（也可以直接作为第一个位置参数）");
            if (string.IsNullOrWhiteSpace(dllPath))
                return UsageError("必须通过 --dll 指定 DLL 路径（也可以作为第二个位置参数）");

            InjectionMethod method = InjectionMethod.RemoteThread;
            if (methodText != null && !InjectionMethods.TryParse(methodText, out method))
                return UsageError($"未知的注入方式：{methodText}。可用：remote、apc、hijack、section、hook（或中文名称、0-4）");

            string fullDllPath;
            try
            {
                fullDllPath = Path.GetFullPath(dllPath.Trim().Trim('"'));
            }
            catch (Exception ex)
            {
                return UsageError("DLL 路径无效：" + ex.Message);
            }

            if (!File.Exists(fullDllPath))
            {
                Console.Error.WriteLine("错误：DLL 文件不存在：" + fullDllPath);
                return 2;
            }

            if (!ProcessResolver.TryResolve(target, out int pid, out string resolveError))
            {
                Console.Error.WriteLine("错误：" + resolveError);
                return 3;
            }

            string processName = "";
            try
            {
                using (Process process = Process.GetProcessById(pid))
                    processName = process.ProcessName;
            }
            catch
            {
            }

            Console.WriteLine("DLLInject CLI");
            Console.WriteLine($"  目标 PID : {pid}" + (string.IsNullOrEmpty(processName) ? "" : $" ({processName})"));
            Console.WriteLine($"  注入方式 : {InjectionMethods.GetDisplayName(method)}");
            Console.WriteLine($"  DLL      : {fullDllPath}");
            Console.WriteLine("  正在注入 ...");

            InjectionOutcome outcome = InjectionEngine.Inject(pid, fullDllPath, method);
            if (!outcome.Success)
            {
                Console.Error.WriteLine("[-] " + outcome.Message);
                return 1;
            }

            Console.WriteLine("[+] " + outcome.Message);

            if (method == InjectionMethod.WindowsHook)
            {
                if (noWait)
                {
                    Console.WriteLine("[!] --no-wait：当前进程即将退出，SetWindowsHookEx 钩子会被系统移除，目标中的钩子 DLL 可能被卸载。");
                    return 0;
                }

                Console.WriteLine("[*] SetWindowsHookEx 钩子由当前注入器进程保持安装；按 Ctrl+C 结束进程（退出后钩子会被系统移除）。");
                using (ManualResetEventSlim stop = new ManualResetEventSlim(false))
                {
                    ConsoleCancelEventHandler handler = (sender, e) =>
                    {
                        e.Cancel = true;
                        stop.Set();
                    };
                    Console.CancelKeyPress += handler;
                    try
                    {
                        stop.Wait();
                    }
                    finally
                    {
                        Console.CancelKeyPress -= handler;
                    }
                }
            }

            return 0;
        }

        private static bool IsOption(string arg, string option)
        {
            return string.Equals(arg, option, StringComparison.OrdinalIgnoreCase);
        }

        private static int UsageError(string message)
        {
            Console.Error.WriteLine("错误：" + message);
            Console.Error.WriteLine("使用 --help 查看命令行帮助。");
            return 2;
        }

        private static void PrintHelp()
        {
            Console.WriteLine("DLLInject CLI - 五种 DLL 注入方式（默认使用远程线程注入）");
            Console.WriteLine();
            Console.WriteLine("用法：");
            Console.WriteLine("  DLLInject.exe --cli --pid <PID> --dll <DLL路径> [--method <方式>]");
            Console.WriteLine("  DLLInject.exe --cli --name <进程名> --dll <DLL路径> [--method <方式>]");
            Console.WriteLine("  DLLInject.exe --cli <PID或进程名> <DLL路径> [方式]");
            Console.WriteLine("  DLLInject.exe --help");
            Console.WriteLine();
            Console.WriteLine("选项：");
            Console.WriteLine("  --pid, -p <PID>       按 PID 指定目标；与 --name 二选一");
            Console.WriteLine("  --name, -n <名称>     按进程名指定目标，例如 notepad 或 notepad.exe");
            Console.WriteLine("                        用 --name 传入纯数字时同样按 PID 处理");
            Console.WriteLine("  --dll, -d <路径>      要注入的 DLL 路径（必须是已存在的文件）");
            Console.WriteLine("  --method, -m <方式>   可选；默认“远程线程注入”。可写中文名、0-4 或别名：");
            Console.WriteLine("                          0 remote   远程线程注入");
            Console.WriteLine("                          1 apc      APC 注入");
            Console.WriteLine("                          2 hijack   线程劫持（x64）");
            Console.WriteLine("                          3 section  Section 映射");
            Console.WriteLine("                          4 hook     SetWindowsHookEx（要求 DLL 导出钩子过程）");
            Console.WriteLine("  --no-wait             仅 hook：成功后立即退出（钩子会随注入器退出而移除）");
            Console.WriteLine("  --cli                 显式进入 CLI 模式（有 - 开头的选项时会自动进入）");
            Console.WriteLine("  --help, -h            显示本帮助");
            Console.WriteLine();
            Console.WriteLine("说明：");
            Console.WriteLine("  * 不带参数启动显示 UI；拖动/传入一个 DLL 路径仍按原方式打开 UI 并选中该 DLL。");
            Console.WriteLine("  * 所有方式都要求注入器与目标进程位数一致（当前构建为 x64）。");
            Console.WriteLine("  * 目标有多个同名进程时，取 PID 最小的那个；需要精确指定时请用 --pid。");
            Console.WriteLine("  * APC/SetWindowsHookEx 需要目标满足相应条件（alertable 线程 / GUI 消息循环），详见 README。");
            Console.WriteLine("  * SetWindowsHookEx 的钩子由当前进程保持安装。CLI 使用 hook 时默认保持等待，");
            Console.WriteLine("    按 Ctrl+C 退出；如配合 --no-wait，则在钩子仍有效后立即退出（目标中的钩子 DLL 可能随钩子被移除）。");
            Console.WriteLine();
            Console.WriteLine("退出码：0 成功；1 注入失败；2 参数错误；3 未找到目标进程");
        }
    }
}
