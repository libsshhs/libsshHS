// Windows OpenSSH can read passphrases via the console even with stdin
// redirected. This adapter runs only the system ssh-keygen, with fixed actions
// on an unpublished key in a private directory. No passphrase in argv or env.
using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Security;

namespace HotStoneSetup {
    public static class KeyConsole {
        [StructLayout(LayoutKind.Sequential)]
        struct Startup {
            public int cb;
            public IntPtr reserved, desktop, title;
            public int x, y, width, height, cols, rows, attr, flags;
            public short show, length;
            public IntPtr reserved2, stdin, stdout, stderr, attributes;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct ProcessInfo { public IntPtr process, thread; public int pid, tid; }
        const string Kernel = "kernel32.dll";
        [DllImport(Kernel)] static extern bool CreatePipe(out IntPtr read, out IntPtr write, IntPtr security, int size);
        [DllImport(Kernel)] static extern bool ReadFile(IntPtr handle, byte[] bytes, int size, out int used, IntPtr overlap);
        [DllImport(Kernel)] static extern bool WriteFile(IntPtr handle, byte[] bytes, int size, out int used, IntPtr overlap);
        [DllImport(Kernel)] static extern bool CloseHandle(IntPtr handle);
        [DllImport(Kernel)] static extern int CreatePseudoConsole(int columnsAndRows, IntPtr input, IntPtr output, int flags, out IntPtr pc);
        [DllImport(Kernel)] static extern void ClosePseudoConsole(IntPtr pc);
        [DllImport(Kernel)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr bytes);
        [DllImport(Kernel)] static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport(Kernel)] static extern bool UpdateProcThreadAttribute(IntPtr list, int flags, IntPtr attribute, IntPtr value, IntPtr size, IntPtr old, IntPtr result);
        [DllImport(Kernel, CharSet = CharSet.Unicode)]
        static extern bool CreateProcessW(string exe, StringBuilder line, IntPtr processAcl, IntPtr threadAcl, bool inherit, int flags,
                                          IntPtr environment, string cwd, ref Startup startup, out ProcessInfo info);
        [DllImport(Kernel)] static extern uint WaitForSingleObject(IntPtr handle, int ms);
        [DllImport(Kernel)] static extern bool GetExitCodeProcess(IntPtr process, out int code);
        [DllImport(Kernel)] static extern bool TerminateProcess(IntPtr process, int code);

        static void Require(bool ok) {
            if (!ok) throw new InvalidOperationException("Windows could not complete the private key check.");
        }
        static void Close(ref IntPtr h) {
            if (h != IntPtr.Zero) { CloseHandle(h); h = IntPtr.Zero; }
        }
        static readonly Encoding Utf8 = new UTF8Encoding(false, true);
        // Keep only transient output from the pseudoconsole. A separate reader
        // is essential even during shutdown, when conhost may still write.
        sealed class Output {
            public IntPtr Pipe;
            readonly StringBuilder text = new StringBuilder();
            bool failed;
            public void Drain() {
                byte[] buffer = new byte[4096];
                try {
                    int used;
                    while (ReadFile(Pipe, buffer, buffer.Length, out used, IntPtr.Zero) && used > 0) {
                        lock (text) {
                            if (text.Length + used > 65536) failed = true;
                            else text.Append(Encoding.ASCII.GetString(buffer, 0, used));
                        }
                    }
                } catch { lock(text) failed = true; }
                finally { Array.Clear(buffer, 0, buffer.Length); }
            }
            public string Screen() {
                lock (text) {
                    Require(!failed);
                    return Regex.Replace(text.ToString(), @"\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\a]*\a)", "");
                }
            }
            public void Await(IntPtr process, string prompt, Stopwatch timer) {
                while (Screen().IndexOf(prompt, StringComparison.OrdinalIgnoreCase) < 0) {
                    if (timer.ElapsedMilliseconds > 20000 || WaitForSingleObject(process, 20) != 258)
                        throw new InvalidOperationException("Expected private console prompt was unavailable.");
                }
            }
        }
        static char[] Extract(SecureString secure) {
            IntPtr ptr = Marshal.SecureStringToBSTR(secure);
            try {
                char[] data = new char[secure.Length];
                Marshal.Copy(ptr, data, 0, data.Length);
                return data;
            } finally { Marshal.ZeroFreeBSTR(ptr); }
        }
        static void Send(IntPtr pipe, SecureString secret) {
            char[] chars = Extract(secret);
            byte[] data = null;
            try {
                data = new byte[Utf8.GetByteCount(chars)+1];
                Utf8.GetBytes(chars, 0, chars.Length, data, 0);
                data[data.Length-1] = 13;
                int sent;
                Require(WriteFile(pipe, data, data.Length, out sent, IntPtr.Zero) && sent == data.Length);
            } finally {
                Array.Clear(chars,0,chars.Length);
                if (data != null) Array.Clear(data,0,data.Length);
            }
        }
        public static bool Match(SecureString first, SecureString second) {
            char[] a = Extract(first), b = null;
            try {
                b = Extract(second);
                if (a.Length != b.Length) return false;
                int n = new UTF32Encoding(false,false,true).GetByteCount(a) / 4;
                if (n < 12 || n > 128) return false;
                int different = 0;
                for (int i=0; i<a.Length; ++i) {
                    if (Char.IsControl(a[i])) return false;
                    different |= a[i] ^ b[i];
                }
                return different == 0;
            } finally {
                Array.Clear(a,0,a.Length);
                if (b != null) Array.Clear(b,0,b.Length);
            }
        }
        // Fixed modes deliberately exclude arbitrary commands, paths in argv
        // and general terminal input. The private key never leaves Windows.
        public static string Run(string directory, SecureString secret, bool create) {
            Require(Match(secret, secret));
            if (Console.IsOutputRedirected || Console.IsInputRedirected || Console.IsErrorRedirected)
                throw new InvalidOperationException("Use an interactive PowerShell console without redirection.");
            string exe = Path.Combine(Environment.SystemDirectory,"OpenSSH","ssh-keygen.exe");
            string options = create ? " -q -t ed25519 -f key" : " -y -f key";
            string line = "\"" + exe + "\"" + options;
            if (create) Require(!File.Exists(Path.Combine(directory,"key")) && !File.Exists(Path.Combine(directory,"key.pub")));
            IntPtr r = IntPtr.Zero, w = IntPtr.Zero, input = IntPtr.Zero, output = IntPtr.Zero;
            IntPtr pc = IntPtr.Zero, size = IntPtr.Zero, env = IntPtr.Zero;
            Startup start = new Startup();
            ProcessInfo proc = new ProcessInfo();
            bool ready = false;
            Output screen = new Output();
            Thread reader = null;
            try {
                Require(CreatePipe(out r, out input, IntPtr.Zero,0));
                Require(CreatePipe(out output, out w, IntPtr.Zero,0));
                Require(CreatePseudoConsole(240 | (30 << 16),r,w,0,out pc)==0);
                Close(ref r); Close(ref w);
                screen.Pipe = output;
                reader = new Thread(screen.Drain);
                reader.IsBackground = true;
                reader.Start();
                InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);
                Require(size.ToInt64()>0);
                start.attributes=Marshal.AllocHGlobal(size);
                ready=InitializeProcThreadAttributeList(start.attributes,1,0,ref size);
                Require(ready);
                Require(UpdateProcThreadAttribute(start.attributes,0,new IntPtr(0x20016),pc,new IntPtr(IntPtr.Size),IntPtr.Zero,IntPtr.Zero));
                start.cb=Marshal.SizeOf(typeof(Startup));
                string block="ProgramData="+Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)+
                    "\0SSH_ASKPASS_REQUIRE=never\0SystemRoot="+Environment.GetEnvironmentVariable("SystemRoot")+
                    "\0TEMP="+directory+"\0TMP="+directory+"\0USERPROFILE="+Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)+"\0\0";
                env=Marshal.StringToHGlobalUni(block);
                Require(CreateProcessW(exe,new StringBuilder(line),IntPtr.Zero,IntPtr.Zero,false,0x80400,env,directory,ref start,out proc));
                Stopwatch timer = Stopwatch.StartNew();
                screen.Await(proc.process,"Enter passphrase",timer);
                Send(input,secret);
                if(create) {
                    screen.Await(proc.process,"same passphrase",timer);
                    Send(input,secret);
                }
                Require(WaitForSingleObject(proc.process,15000)==0);
                int code;
                Require(GetExitCodeProcess(proc.process,out code) && code==0);
            } finally {
                if (proc.process!=IntPtr.Zero && WaitForSingleObject(proc.process,0)==258) {
                    TerminateProcess(proc.process,1);
                    WaitForSingleObject(proc.process,2000);
                }
                Close(ref proc.thread); Close(ref proc.process);
                if (ready) DeleteProcThreadAttributeList(start.attributes);
                if (start.attributes!=IntPtr.Zero) Marshal.FreeHGlobal(start.attributes);
                if (env!=IntPtr.Zero) Marshal.FreeHGlobal(env);
                Close(ref r); Close(ref w); Close(ref input);
                if (pc!=IntPtr.Zero) ClosePseudoConsole(pc);
                if (reader!=null && reader.IsAlive) reader.Join(2000);
                Close(ref output);
            }
            if(create) return "";
            MatchCollection found = Regex.Matches(screen.Screen(),@"ssh-ed25519 [A-Za-z0-9+/]{68}(?=\s|$)");
            Require(found.Count==1);
            return found[0].Value;
        }
    }
}
