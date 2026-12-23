using DLLInject.Cli;
using System;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DLLInject
{
    static class Program
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FreeConsole();

        /// <summary>
        /// 应用程序的主入口点。
        /// 带命令行选项（或 --cli）时进入 CLI 模式、不创建任何窗口；否则进入 WinForms UI。
        /// </summary>
        [STAThread]
        static int Main(string[] args)
        {
            if (CliRunner.IsCliInvocation(args))
                return CliRunner.Run(args);

            // 本程序是控制台子系统的可执行文件。无参数进入 UI 时脱离启动时附带的控制台：
            // 双击启动时控制台窗口会随之关闭；从 cmd 启动时只断开本进程，不会关闭用户的终端。
            try
            {
                FreeConsole();
            }
            catch
            {
            }

            Application.SetHighDpiMode(HighDpiMode.SystemAware);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new Form1(args));
            return 0;
        }
    }
}
