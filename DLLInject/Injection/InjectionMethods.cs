using System;
using System.Linq;

namespace DLLInject.Injection
{
    /// <summary>
    /// 支持的注入方式。枚举值与 UI 下拉框的顺序一致。
    /// </summary>
    public enum InjectionMethod
    {
        RemoteThread = 0,
        Apc = 1,
        ThreadHijack = 2,
        SectionMapping = 3,
        WindowsHook = 4,
    }

    public static class InjectionMethods
    {
        public static readonly string[] DisplayNames =
        {
            "远程线程注入",
            "APC 注入",
            "线程劫持",
            "Section 映射",
            "SetWindowsHookEx",
        };

        public static string GetDisplayName(InjectionMethod method)
        {
            int index = (int)method;
            return index >= 0 && index < DisplayNames.Length ? DisplayNames[index] : method.ToString();
        }

        /// <summary>
        /// 解析下拉框文字、枚举名、数字或命令行别名。
        /// </summary>
        public static bool TryParse(string text, out InjectionMethod method)
        {
            method = InjectionMethod.RemoteThread;
            if (string.IsNullOrWhiteSpace(text))
                return false;

            string trimmed = text.Trim();
            if (int.TryParse(trimmed, out int index) && index >= 0 && index < DisplayNames.Length)
            {
                method = (InjectionMethod)index;
                return true;
            }

            string key = Normalize(trimmed);
            switch (key)
            {
                case "远程线程注入":
                case "远程线程":
                case "remotethread":
                case "createremotethread":
                case "remote":
                case "crt":
                    method = InjectionMethod.RemoteThread;
                    return true;

                case "apc注入":
                case "apc":
                case "queueuserapc":
                case "ntqueueapcthread":
                    method = InjectionMethod.Apc;
                    return true;

                case "线程劫持":
                case "线程执行劫持":
                case "threadhijack":
                case "threadhijacking":
                case "hijack":
                case "sethreadcontext":
                    method = InjectionMethod.ThreadHijack;
                    return true;

                case "section映射":
                case "section":
                case "sectionmapping":
                case "mapping":
                case "映射注入":
                case "映射":
                    method = InjectionMethod.SectionMapping;
                    return true;

                case "setwindowshookex":
                case "windowshookex":
                case "windowshook":
                case "hook":
                case "消息钩子注入":
                case "消息钩子":
                case "钩子注入":
                    method = InjectionMethod.WindowsHook;
                    return true;

                default:
                    return false;
            }
        }

        private static string Normalize(string value)
        {
            return new string(value.Where(c => !char.IsWhiteSpace(c) && c != '_' && c != '-').ToArray())
                .ToLowerInvariant();
        }
    }
}
