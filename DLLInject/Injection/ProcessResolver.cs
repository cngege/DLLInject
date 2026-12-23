using System;
using System.Diagnostics;
using System.Globalization;
using System.Linq;

namespace DLLInject.Injection
{
    /// <summary>
    /// 把用户输入的“进程名或 PID”解析成 PID。
    /// 纯数字按 PID 处理；其余按进程名处理（可带或不带 .exe）。
    /// </summary>
    public static class ProcessResolver
    {
        public static bool TryResolve(string target, out int pid, out string error)
        {
            pid = 0;
            error = null;

            if (string.IsNullOrWhiteSpace(target))
            {
                error = "进程名称或 PID 不能为空";
                return false;
            }

            string text = target.Trim().Trim('"');

            // 纯数字：按 PID 定位，不再当进程名搜索。
            if (text.Length > 0 && text.All(char.IsDigit))
            {
                if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int inputPid) || inputPid <= 0)
                {
                    error = $"无效的 PID: {text}";
                    return false;
                }

                try
                {
                    using (Process.GetProcessById(inputPid))
                    {
                        pid = inputPid;
                        return true;
                    }
                }
                catch (ArgumentException)
                {
                    error = $"未找到 PID 为 {text} 的进程";
                    return false;
                }
                catch (InvalidOperationException)
                {
                    error = $"未找到 PID 为 {text} 的进程";
                    return false;
                }
            }

            string processName = text;
            if (processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                processName = processName.Substring(0, processName.Length - 4);

            if (processName.Length == 0)
            {
                error = "进程名称不能为空";
                return false;
            }

            Process[] processes;
            try
            {
                processes = Process.GetProcessesByName(processName);
            }
            catch (Exception ex)
            {
                error = $"按进程名查找失败: {ex.Message}";
                return false;
            }

            try
            {
                if (processes.Length == 0)
                {
                    error = $"未找到进程名为 {text} 的进程";
                    return false;
                }

                // 同名进程有多个时，取 PID 最小的那个，保证结果稳定。
                Process chosen = processes.OrderBy(p => p.Id).First();
                pid = chosen.Id;
                return true;
            }
            finally
            {
                foreach (Process p in processes)
                    p.Dispose();
            }
        }
    }
}
