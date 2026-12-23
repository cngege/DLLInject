using DLLInject.data;
using DLLInject.Injection;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Tools.Address;
using Tools.Fileoperate;

namespace DLLInject
{
    public partial class Form1 : Form {
        // 仅“卸载”还在使用这些 Win32 API；注入本身的 P/Invoke 在 Injection/NativeMethods.cs 中。
        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        public static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, uint dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out int lpThreadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetExitCodeThread(IntPtr hThread, out IntPtr lpExitCode);

        InIFile config;
        BindingList<FileItem> dll_lists = new();
        readonly string[] args;

        // 和进程名称一样，注入方式也保存在同一个配置段中。
        private string ConfigSection => File.Exists(Path.Combine(Application.StartupPath, "config.ini")) ? "Main" : Application.ExecutablePath;


        public Form1(string[] args) {
            this.args = args;
            InitializeComponent();
        }

        private void Form1_Load(object sender, EventArgs e) {
            this.MinimumSize = this.Size;
            this.MaximumSize = this.Size;
            if (File.Exists(Path.Combine(Application.StartupPath, "config.ini"))) {
                config = new InIFile(Path.Combine(Application.StartupPath, "config.ini"));
                textBox1.Text = config.Read("Main", "Filename", "Minecraft.Windows");
                label1.Text = config.Read("Main", "PATH", "未选择DLL");
            } else {
                config = new InIFile(Path.Combine(System.Environment.GetEnvironmentVariable("TEMP"), "config.ini"));
                //Application.ExecutablePath
                textBox1.Text = config.Read(Application.ExecutablePath, "Filename", "Minecraft.Windows");
                label1.Text = config.Read(Application.ExecutablePath, "PATH", "未选择DLL");
            }
            // 读取列表
            string lists_ = config.Read(Application.ExecutablePath, "DllLists", "");
            string select_ = config.Read(Application.ExecutablePath, "CurrentSelect", "0");
            int select = int.Parse(select_);

            dll_lists = new BindingList<FileItem>(lists_.Split(",").Where(path => !string.IsNullOrWhiteSpace(path)).Select(path => new FileItem(path)).ToList());

            if (args.Length >= 1) {
                if (args[0].ToLower().EndsWith(".dll")) {
                    if (!dll_lists.Contains(new FileItem(args[0]))) {
                        dll_lists.Add(new FileItem(args[0]));
                        config.Write(Application.ExecutablePath, "DllLists", string.Join(",", dll_lists.Select(item => item.FilePath)));
                        //更新下拉列表框
                    }
                    label1.Text = args[0];
                    if (File.Exists(Path.Combine(Application.StartupPath, "config.ini"))) {
                        config.Write("Main", "PATH", args[0]);
                    } else {
                        config.Write(Application.ExecutablePath, "PATH", args[0]);
                    }
                }
            }
            combo_box_dll_lists.DataSource = dll_lists;
            if (select < dll_lists.Count) {
                combo_box_dll_lists.SelectedIndex = select;
            } else {
                combo_box_dll_lists.SelectedIndex = dll_lists.Count - 1;
            }

            // 读取上次记忆的注入方式，没有或无法识别时默认选第一项“远程线程注入”。
            string savedMethod = config.Read(ConfigSection, "InjectMethod", InjectionMethods.DisplayNames[0]);
            inject_method_combo_box.SelectedIndex = InjectionMethods.TryParse(savedMethod, out InjectionMethod injectMethod)
                ? (int)injectMethod
                : 0;
        }

        // 选择按钮点击事件 选择DLL
        private void button2_Click(object sender, EventArgs e) {
            var loadFile = new OpenFileDialog();
            loadFile.Filter = "所有DLL文件|*.dll";//设置文件类型
            loadFile.Title = "选择要注入的dll";//设置标题
            //loadFile.AddExtension = true;//是否自动增加所辍名
            loadFile.AutoUpgradeEnabled = true;//是否随系统升级而升级外观
            loadFile.Multiselect = false;       //是否可以多选
            if (loadFile.ShowDialog() == DialogResult.OK) {
                label1.Text = loadFile.FileName;
                if (File.Exists(Path.Combine(Application.StartupPath, "config.ini"))) {
                    config.Write("Main", "PATH", loadFile.FileName);
                } else {
                    config.Write(Application.ExecutablePath, "PATH", loadFile.FileName);
                }
                var index = dll_lists.ToList().FindIndex(item => item.FilePath == loadFile.FileName);
                if (index == -1) {
                    index = dll_lists.Count;
                    dll_lists.Add(new FileItem(loadFile.FileName));
                    config.Write(Application.ExecutablePath, "DllLists", string.Join(",", dll_lists.Select(item => item.FilePath)));
                }
                if (dll_lists.Count > 0) combo_box_dll_lists.SelectedIndex = index;
                config.Write(Application.ExecutablePath, "CurrentSelect", index.ToString());
            }
        }

        //注入 按钮
        private void button1_Click(object sender, EventArgs e) {
            if (File.Exists(Path.Combine(Application.StartupPath, "config.ini"))) {
                config.Write("Main", "Filename", textBox1.Text);
            } else {
                config.Write(Application.ExecutablePath, "Filename", textBox1.Text);
            }
            if (inject_method_combo_box.SelectedIndex >= 0) {
                config.Write(ConfigSection, "InjectMethod", inject_method_combo_box.SelectedItem?.ToString() ?? InjectionMethods.DisplayNames[0]);
            }
            if (textBox1.Text != "" && File.Exists(label1.Text)) {
                Inject();
            }
        }

        //判断鼠标右键
        private void button1_MouseDown(object sender, MouseEventArgs e) {
            if (e.Button == MouseButtons.Right) {
                if (MessageBox.Show("是否要从目标进程中卸载该dll", "", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) == DialogResult.OK) {
                    UnInject();
                    MessageBox.Show("已经尝试卸载dll");
                }
            }
        }

        //注入处理函数
        void Inject() {
            try {
                if (inject_method_combo_box.SelectedIndex < 0) {
                    label2.Text = "请选择注入方式";
                    return;
                }

                InjectionMethod method = (InjectionMethod)inject_method_combo_box.SelectedIndex;
                if (!ProcessResolver.TryResolve(textBox1.Text, out int pid, out string resolveError)) {
                    label2.Text = resolveError;
                    return;
                }

                label2.Text = $"找到进程|PID:{pid}|尝试注入...";
                InjectionOutcome outcome = InjectionEngine.Inject(pid, label1.Text, method);
                label2.Text = outcome.Message;
                if (!outcome.Success) {
                    // 失败详情可能比状态栏长，放到对话框中方便查看。
                    MessageBox.Show(outcome.Message, "注入失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            } catch (Exception e) {
                label2.Text = "注入失败：" + e.Message;
                MessageBox.Show(e.Message, "注入错误");
            }
        }

        //卸载处理函数
        void UnInject() {
            try {
                if (!ProcessResolver.TryResolve(textBox1.Text, out int pid, out string resolveError)) {
                    label2.Text = resolveError;
                    return;
                }

                label2.Text = $"找到进程|PID:{pid}|尝试卸载...";
                IntPtr hProcess = Address.OpenProcess(0x1F0FFF, false, pid);
                if (hProcess == IntPtr.Zero) {
                    label2.Text = $"找到进程|PID:{pid}|创建进程句柄失败";
                    return;
                }

                try {
                    IntPtr ModulePtr = GetModuleAddr(pid, label1.Text);
                    if (ModulePtr == IntPtr.Zero) {
                        label2.Text = $"找到进程|PID:{pid}|获取模块地址失败";
                        return;
                    }

                    IntPtr ThreadFree = CreateRemoteThread(hProcess, IntPtr.Zero, 0, GetProcAddress(Address.GetModuleHandleA("Kernel32"), "FreeLibrary"), ModulePtr, 0, out int threadidfree);
                    if (ThreadFree == IntPtr.Zero) {
                        label2.Text = $"找到进程|PID:{pid}|创建远程线程B失败";
                        return;
                    }

                    try {
                        _ = WaitForSingleObject(ThreadFree, int.MaxValue);
                        if (!GetExitCodeThread(ThreadFree, out IntPtr ExitCode_Free)) {
                            label2.Text = $"找到进程|PID:{pid}|无法获得线程退出代码";
                            return;
                        }
                        if (ExitCode_Free == IntPtr.Zero) {
                            label2.Text = $"找到进程|PID:{pid}|远程调用FreeLibrary错误";
                            return;
                        }
                    } finally {
                        Address.CloseHandle(ThreadFree);
                    }

                    label2.Text = $"找到进程|PID:{pid}|卸载成功";
                } finally {
                    Address.CloseHandle(hProcess);
                }
            } catch (Exception e) {
                MessageBox.Show(e.Message, "远程卸载错误");
            }
        }
        private void label1_DragDrop(object sender, DragEventArgs e) {
            string path = ((System.Array)e.Data.GetData(DataFormats.FileDrop)).GetValue(0).ToString();       //获得路径
            if (path.ToLower().EndsWith(".dll")) {
                label1.Text = path;
                if (File.Exists(Application.StartupPath + "config.ini")) {
                    config.Write("Main", "PATH", path);
                } else {
                    config.Write(Application.ExecutablePath, "PATH", path);
                }
                dll_lists.Add(new FileItem(path));
                config.Write(Application.ExecutablePath, "DllLists", string.Join(",", dll_lists));
            }
        }

        private void label1_DragEnter(object sender, DragEventArgs e) {
            if (e.Data.GetDataPresent(DataFormats.FileDrop)) {
                string path = ((System.Array)e.Data.GetData(DataFormats.FileDrop)).GetValue(0).ToString();       //获得路径
                if (path.ToLower().EndsWith(".dll")) e.Effect = DragDropEffects.Link;
            } else {
                e.Effect = DragDropEffects.None;
            }
        }

        /// <summary>
        /// 跨进程获取其中的模块地址
        /// </summary>
        /// <param name="pid">进程PID</param>
        /// <param name="path">模块路径名,或单独的名字</param>
        /// <returns></returns>
        public static IntPtr GetModuleAddr(int pid, string path) {
            Process processById = Process.GetProcessById(pid);      // 如果没有这样的一个进程 则抛出一个异常
            for (int i = 0; i < processById.Modules.Count; i++) {
                if (processById.Modules[i].FileName == path || processById.Modules[i].ModuleName == path) {
                    return processById.Modules[i].BaseAddress;
                }
            }

            return IntPtr.Zero;
        }

        // 托盘右键菜单，注入按钮事件
        private void InjectToolStripMenuItem_Click(object sender, EventArgs e) {
            Inject();

        }
        // 托盘右键菜单，加载按钮事件
        private void LoadDllFileToolStripMenuItem_Click(object sender, EventArgs e) {
            button2_Click(null, null);
        }
        // 托盘右键菜单，卸载按钮事件
        private void UnInjectToolStripMenuItem_Click(object sender, EventArgs e) {
            if (MessageBox.Show("是否要从目标进程中卸载该dll", "", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) == DialogResult.OK) {
                UnInject();
            }
        }
        // 托盘右键菜单，退出按钮事件
        private void ExitToolStripMenuItem_Click(object sender, EventArgs e) {
            Application.Exit();
        }
        // 点击最小化时的事件
        protected override void WndProc(ref Message m) {
            if (m.WParam.ToInt64() == 0xF020)                //最小化
            {
                this.Hide();
                return;
            }
            base.WndProc(ref m);
        }

        //点击托盘图标
        private void notifyIcon1_Click(object sender, EventArgs e) {
            var Mouseevent = (MouseEventArgs)e;
            if (Mouseevent.Button == MouseButtons.Left) {
                if (this.Visible) {
                    this.Hide();
                } else {
                    this.Show();
                }
            }
        }

        /// <summary>
        /// 当下拉列表的值更改时触发
        /// </summary>
        /// <param name="sender"></param>
        /// <param name="e"></param>
        private void combo_box_dll_lists_SelectedIndexChanged(object sender, EventArgs e) {
            label1.Text = dll_lists[combo_box_dll_lists.SelectedIndex].FilePath;
            config.Write(Application.ExecutablePath, "CurrentSelect", combo_box_dll_lists.SelectedIndex.ToString());
        }

        /// <summary>
        /// 注入方式改变时立即写入配置，下次启动时恢复上一次的选择。
        /// </summary>
        private void inject_method_combo_box_SelectedIndexChanged(object sender, EventArgs e) {
            if (config == null || inject_method_combo_box.SelectedIndex < 0)
                return;
            string methodName = inject_method_combo_box.SelectedItem?.ToString()
                ?? InjectionMethods.DisplayNames[inject_method_combo_box.SelectedIndex];
            config.Write(ConfigSection, "InjectMethod", methodName);
        }
    }
}
