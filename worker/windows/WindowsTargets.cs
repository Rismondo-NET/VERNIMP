using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using Microsoft.Win32.SafeHandles;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Vernimp.Windows {
    // A damaged identity can belong to a pending request, with no certificate
    // in the store yet. Enumerate names only, restricted to the agent namespace.
    public static class AgentKeyNames {
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int NCryptOpenStorageProvider(out IntPtr provider, string name, int flags);
        [DllImport("ncrypt.dll", ExactSpelling = true)]
        private static extern int NCryptEnumKeys(IntPtr provider, IntPtr scope, out IntPtr key, ref IntPtr cursor, int flags);
        [DllImport("ncrypt.dll", ExactSpelling = true)]
        private static extern int NCryptFreeBuffer(IntPtr buffer);
        [DllImport("ncrypt.dll", ExactSpelling = true)]
        private static extern int NCryptFreeObject(IntPtr handle);

        public static string[] Read() {
            const int machine = 0x20, noMore = unchecked((int)0x8009002A);
            IntPtr provider, cursor = IntPtr.Zero;
            var names = new System.Collections.Generic.List<string>();
            if (NCryptOpenStorageProvider(out provider, "Microsoft Software Key Storage Provider", 0) != 0)
                throw new InvalidOperationException("agent_keys_unavailable");
            try {
                for (;;) {
                    IntPtr key;
                    int result = NCryptEnumKeys(provider, IntPtr.Zero, out key, ref cursor, machine);
                    if (result == noMore) return names.ToArray();
                    if (result != 0) throw new InvalidOperationException("agent_keys_unavailable");
                    try {
                        // pszName is the first field of NCryptKeyName.
                        string name = Marshal.PtrToStringUni(Marshal.ReadIntPtr(key));
                        if (name != null && Regex.IsMatch(name, @"\AVernimpWorker-[a-f0-9]{32}\z")) names.Add(name);
                    } finally { NCryptFreeBuffer(key); }
                }
            } finally {
                if (cursor != IntPtr.Zero) NCryptFreeBuffer(cursor);
                NCryptFreeObject(provider);
            }
        }
    }

    public static class RegistryKeyTime {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RegQueryInfoKeyW(SafeRegistryHandle key, IntPtr name, IntPtr nameLength, IntPtr reserved, IntPtr keys, IntPtr longestKey,
            IntPtr longestClass, IntPtr values, IntPtr longestName, IntPtr longestValue, IntPtr security, out long written);

        // When the key or one of its values was last written, in units of 100 ns.
        public static long Read(SafeRegistryHandle key) {
            long written;
            int error = RegQueryInfoKeyW(key, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out written);
            if (error != 0) throw new Win32Exception(error);
            return written;
        }
    }

    internal static class WorkerFile {
        [StructLayout(LayoutKind.Sequential)]
        internal struct FileInfo {
            public uint Attributes, CreatedLow, CreatedHigh, AccessLow, AccessHigh,
                WrittenLow, WrittenHigh, Serial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        internal static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        internal static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfo info);
    }

    // Ask Restart Manager about this file only. Never request a shutdown.
    // More than one holder, PID reuse or an incomplete query proves nothing.
    public static class InstanceLock {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Holder {
            public int ProcessId;
            public uint StartLow, StartHigh;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Application;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string Service;
            public uint Type, Status, Session, Restartable;
        }
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RmStartSession(out uint session, uint flags, StringBuilder key);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RmRegisterResources(uint session, uint count, string[] paths, uint apps, IntPtr processes, uint services, IntPtr names);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("rstrtmgr.dll", ExactSpelling = true)]
        private static extern int RmGetList(uint session, out uint needed, ref uint count, [Out] Holder[] holders, out uint reason);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("rstrtmgr.dll", ExactSpelling = true)]
        private static extern int RmEndSession(uint session);

        public static int Owner(string path) {
            uint session, needed, count = 1, reason;
            if (RmStartSession(out session, 0, new StringBuilder(33)) != 0) return 0;
            try {
                var holders = new Holder[1];
                if (RmRegisterResources(session, 1, new[] { path }, 0, IntPtr.Zero, 0, IntPtr.Zero) != 0 ||
                    RmGetList(session, out needed, ref count, holders, out reason) != 0 || count != 1) return 0;
                var owner = holders[0];
                using (var process = Process.GetProcessById(owner.ProcessId)) {
                    long start = ((long)owner.StartHigh << 32) | owner.StartLow;
                    return process.StartTime.ToFileTimeUtc() == start ? owner.ProcessId : 0;
                }
            } finally { RmEndSession(session); }
        }
    }

    // DELETE access and no sharing pin the checked name, contents and disposition
    // to the same file. Never follow a link or delete a second name for a file.
    public sealed class RemovalFile : IDisposable {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint size, uint flags);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle file, int kind, ref byte value, uint size);

        public readonly FileStream Stream;
        public RemovalFile(string path, bool decision) {
            const uint ReadDelete = 0x80010000, Write = 0x40000000, OpenExisting = 3, OpenReparsePoint = 0x00200000;
            var file = WorkerFile.CreateFileW(path, ReadDelete | (decision ? Write : 0u), 0, IntPtr.Zero,
                OpenExisting, OpenReparsePoint, IntPtr.Zero);
            try {
                WorkerFile.FileInfo info;
                if (file.IsInvalid || !WorkerFile.GetFileInformationByHandle(file, out info) || info.Links != 1 ||
                    (info.Attributes & (uint)(FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0) throw new IOException();
                var name = new StringBuilder(1024);
                uint length = GetFinalPathNameByHandleW(file, name, (uint)name.Capacity, 0);
                if (length == 0 || length >= name.Capacity || Path.GetFileName(name.ToString()) != Path.GetFileName(path))
                    throw new IOException();
                Stream = new FileStream(file, decision ? FileAccess.ReadWrite : FileAccess.Read);
            } catch { file.Dispose(); throw; }
        }
        public string Digest() {
            Stream.Position = 0;
            using (var hash = System.Security.Cryptography.SHA256.Create())
                return BitConverter.ToString(hash.ComputeHash(Stream)).Replace("-", "").ToLowerInvariant();
        }
        public byte[] Read(int limit) {
            if (Stream.Length > limit) throw new IOException();
            Stream.Position = 0;
            using (var reader = new BinaryReader(Stream, Encoding.UTF8, true)) return reader.ReadBytes((int)Stream.Length);
        }
        public void Delete() {
            byte remove = 1; // FileDispositionInfo
            if (!SetFileInformationByHandle(Stream.SafeFileHandle, 4, ref remove, 1)) throw new Win32Exception();
            Dispose();
        }
        public void Dispose() { Stream.Dispose(); }
    }

    // Read only the collector's fixed file in the protected worker directory.
    // Pin metadata and contents to the same non-following, read-only handle.
    public static class RoleObservation {
        public static byte[] Read(string directory, string provider, DateTime utc) {
            string name;
            switch (provider) {
                case "tomcat": name = "tomcat-inventory.json"; break;
                case "exchange": name = "exchange-inventory.json"; break;
                case "rds_role": name = "rds-inventory.json"; break;
                default: throw new ArgumentException();
            }
            const uint OpenExisting = 3, OpenReparsePoint = 0x00200000, ReadOnly = 0x80000000;
            using (var file = WorkerFile.CreateFileW(Path.Combine(directory, name), ReadOnly, (uint)FileShare.Read,
                IntPtr.Zero, OpenExisting, OpenReparsePoint, IntPtr.Zero)) {
                if (file.IsInvalid) {
                    if (Marshal.GetLastWin32Error() == 2) return null;
                    throw new IOException();
                }
                WorkerFile.FileInfo info;
                if (!WorkerFile.GetFileInformationByHandle(file, out info) ||
                    (info.Attributes & (uint)(FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0 ||
                    info.Links != 1 || info.SizeHigh != 0 || info.SizeLow == 0 || info.SizeLow > 65536) throw new IOException();
                var age = utc - DateTime.FromFileTimeUtc(((long)info.WrittenHigh << 32) | info.WrittenLow);
                if (age < TimeSpan.Zero || age >= TimeSpan.FromDays(1)) throw new IOException();
                using (var stream = new FileStream(file, FileAccess.Read)) {
                    byte[] data = new byte[info.SizeLow];
                    for (int n = 0; n < data.Length; ) {
                        int count = stream.Read(data, n, data.Length - n);
                        if (count < 1) throw new EndOfStreamException();
                        n += count;
                    }
                    return data;
                }
            }
        }
    }

    // The part of a system store that this computer keeps in its own registry key. The store that .NET opens
    // by name is the sum of all parts, among them those of a group policy, which an agent must not change.
    public static class RegistryStore {
        public static X509Store Open(string name, bool machine, bool write) {
            // CERT_STORE_PROV_SYSTEM_REGISTRY_W with CERT_SYSTEM_STORE_LOCAL_MACHINE or CERT_SYSTEM_STORE_CURRENT_USER
            const uint LocalMachine = 0x20000, CurrentUser = 0x10000, Existing = 0x4000, ReadOnly = 0x8000;
            IntPtr store = CertOpenStore(new IntPtr(13), 0, IntPtr.Zero,
                (machine ? LocalMachine : CurrentUser) | Existing | (write ? 0u : ReadOnly), name);
            if (store == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try { return new X509Store(store); } // duplicates the store handle
            finally { CertCloseStore(store, 0); }
        }

        // X509Store.Add replaces an entry with the same certificate. This one returns false and leaves it alone.
        public static bool AddNew(string name, bool machine, X509Certificate2 certificate) {
            const uint New = 1; // CERT_STORE_ADD_NEW
            using (X509Store store = Open(name, machine, true)) {
                if (CertAddCertificateContextToStore(store.StoreHandle, certificate.Handle, New, IntPtr.Zero)) return true;
                int error = Marshal.GetLastWin32Error();
                if (error == unchecked((int)0x80092005)) return false; // CRYPT_E_EXISTS
                throw new Win32Exception(error);
            }
        }

        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr crypt, uint flags, string name);
        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CertAddCertificateContextToStore(IntPtr store, IntPtr certificate, uint disposition, IntPtr added);
        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CertCloseStore(IntPtr store, uint flags);
    }

    public static class DirectoryCertificate {
        // CERT_STORE_PROV_SYSTEM_W and CERT_SYSTEM_STORE_SERVICES. The name
        // is fixed and local; no arbitrary store or machine can be selected.
        public static X509Store OpenNtdsPersonal(bool write) {
            return OpenNtdsPersonalWith(write, CertOpenStore);
        }

        private static X509Store OpenNtdsPersonalWith(bool write, Func<IntPtr, uint, IntPtr, uint, string, IntPtr> open) {
            const uint ServiceStore = 0x50000, Existing = 0x4000, ReadOnly = 0x8000;
            IntPtr store = open(new IntPtr(10), 0, IntPtr.Zero,
                ServiceStore | (write ? 0u : Existing | ReadOnly), @"NTDS\My");
            if (store == IntPtr.Zero) {
                int error = Marshal.GetLastWin32Error();
                if (!write && (error == 2 || error == unchecked((int)0x80092004))) return null;
                throw new Win32Exception(error);
            }
            try { return new X509Store(store); } // duplicates the store handle
            finally { CertCloseStore(store, 0); }
        }

        public static bool NamesDomainController(X509Certificate2 certificate, string name) {
            // CERT_NAME_DNS_TYPE / CERT_NAME_SEARCH_ALL_NAMES_FLAG. Windows
            // falls back to the common name when there are no DNS SANs.
            const uint DnsName = 6, AllNames = 2;
            uint size = CertGetNameStringW(certificate.Handle, DnsName, AllNames, IntPtr.Zero, IntPtr.Zero, 0);
            if (size < 2 || size > 65536) return false;
            IntPtr buffer = Marshal.AllocHGlobal(checked((int)size * 2));
            try {
                if (CertGetNameStringW(certificate.Handle, DnsName, AllNames, IntPtr.Zero, buffer, size) != size) return false;
                foreach (string candidate in Marshal.PtrToStringUni(buffer, (int)size).Split('\0')) {
                    if (String.Equals(candidate, name, StringComparison.OrdinalIgnoreCase)) return true;
                }
                return false;
            } finally { Marshal.FreeHGlobal(buffer); }
        }

        public static byte[] ReadLocalLdapsLeaf(string name) {
            // The local observation determines which leaf is selected. It
            // sends no LDAP requests and makes no trust or verification claim.
            return LocalLeaf(name, 636, (sender, cert, chain, errors) => cert != null);
        }

        // Outcomes of ProbeLocalLdaps. Only Certificate carries a leaf.
        public const int ProbeCertificate = 0, ProbeClosedWithoutCertificate = 1, ProbeUnknown = 2;

        // A read-only handshake with the local port 636 that says what it saw.
        // ClosedWithoutCertificate needs all of: the connection was made, the
        // client hello was sent, the server sent not a single byte and closed or
        // reset the connection, and no timeout. A server that answered anything
        // (an alert, a hello), a timeout, a refused connection or any other
        // failure is Unknown. Even ClosedWithoutCertificate does not prove that
        // no certificate is configured; the caller weighs it with the stores.
        public static int ProbeLocalLdaps(string name, out byte[] raw) {
            if (String.IsNullOrEmpty(name)) throw new ArgumentException();
            return Probe(name, 636, out raw);
        }

        private static int Probe(string name, int port, out byte[] raw) {
            raw = null;
            bool presented = false;
            try {
                using (var client = new TcpClient(AddressFamily.InterNetwork)) {
                    WaitFor(client.ConnectAsync(IPAddress.Loopback, port), 2500);
                    var counted = new CountingStream(client.GetStream());
                    using (var tls = new SslStream(counted, false, (sender, cert, chain, errors) => { presented |= cert != null; return cert != null; })) {
                        Task handshake = tls.AuthenticateAsClientAsync(name, new X509CertificateCollection(), SslProtocols.None, false);
                        try { WaitFor(handshake, 4000); }
                        catch (Exception e) {
                            if ((e is IOException || e is AuthenticationException) && !presented &&
                                counted.BytesWritten > 0 && counted.BytesRead == 0 && counted.Closed) return ProbeClosedWithoutCertificate;
                            return ProbeUnknown;
                        }
                        if (!presented || tls.RemoteCertificate == null) return ProbeUnknown;
                        raw = tls.RemoteCertificate.GetRawCertData();
                        return ProbeCertificate;
                    }
                }
            } catch { raw = null; return ProbeUnknown; }
        }

        // Counts what passes, and whether the server ended the stream (end of
        // stream or a reset), to tell "closed without a byte" from the rest.
        private sealed class CountingStream : Stream {
            private readonly Stream inner;
            public long BytesRead, BytesWritten;
            public bool Closed;
            public CountingStream(Stream inner) { this.inner = inner; }
            public override bool CanRead { get { return true; } }
            public override bool CanWrite { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override void Flush() { inner.Flush(); }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override int Read(byte[] buffer, int offset, int count) {
                int n;
                try { n = inner.Read(buffer, offset, count); }
                catch (IOException e) {
                    var socket = e.InnerException as SocketException;
                    if (socket != null && (socket.SocketErrorCode == SocketError.ConnectionReset || socket.SocketErrorCode == SocketError.ConnectionAborted)) Closed = true;
                    throw;
                }
                if (n == 0) Closed = true;
                BytesRead += n;
                return n;
            }
            public override void Write(byte[] buffer, int offset, int count) {
                inner.Write(buffer, offset, count);
                BytesWritten += count;
            }
            protected override void Dispose(bool disposing) {
                if (disposing) inner.Dispose();
                base.Dispose(disposing);
            }
        }

        public static byte[] ReadTrustedDirectoryLeaf(string name, int port) {
            if (String.IsNullOrEmpty(name) || (port != 636 && port != 3269)) throw new ArgumentException();
            return LocalLeaf(name, port, null); // SslStream's standard host and chain checks
        }

        private static byte[] LocalLeaf(string name, int port, RemoteCertificateValidationCallback validation) {
            using (var client = new TcpClient(AddressFamily.InterNetwork)) {
                WaitFor(client.ConnectAsync(IPAddress.Loopback, port), 2500);
                using (var tls = new SslStream(client.GetStream(), false, validation)) {
                    WaitFor(tls.AuthenticateAsClientAsync(name, new X509CertificateCollection(), SslProtocols.None, false), 4000);
                    if (tls.RemoteCertificate == null) throw new InvalidOperationException();
                    return tls.RemoteCertificate.GetRawCertData();
                }
            }
        }

        // The certificate that a mail port of this computer presents, or null if SMTP
        // answers in full and does not name STARTTLS. No message is sent and nothing is
        // trusted. Anything else is an exception: it does not show what the port has.
        public static byte[] ReadMailLeaf(IPAddress address, int port, bool smtp) {
            byte[] raw = null;
            // The call comes from the address that it goes to, so one that this computer
            // no longer has fails here, and no other computer is asked.
            using (var client = new TcpClient(new IPEndPoint(address, 0))) {
                WaitFor(client.ConnectAsync(address, port), 2500);
                var stream = client.GetStream();
                if (smtp) {
                    var watch = Stopwatch.StartNew();
                    Reply(stream, watch, "220");
                    string offer = Ask(stream, watch, "EHLO localhost", "250");
                    if (!Regex.IsMatch(offer, "^250[ -]STARTTLS[ \\t]*\r?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)) return null;
                    Ask(stream, watch, "STARTTLS", "220");
                }
                using (var tls = new SslStream(stream, false, (sender, cert, chain, errors) => { if (cert != null) raw = cert.GetRawCertData(); return cert != null; })) {
                    try { WaitFor(tls.AuthenticateAsClientAsync("localhost", new X509CertificateCollection(), SslProtocols.None, false), 4000); }
                    catch (IOException) { } // Exchange closes the connection when it has no certificate
                    catch (AuthenticationException) { }
                    if (raw == null) throw new IOException();
                    return raw;
                }
            }
        }

        private static string Ask(Stream stream, Stopwatch watch, string command, string code) {
            byte[] line = Encoding.ASCII.GetBytes(command + "\r\n");
            stream.Write(line, 0, line.Length);
            return Reply(stream, watch, code);
        }

        // One reply of SMTP, byte by byte, so that nothing of the handshake is taken with it.
        // Every line has this code and a hyphen after it, the last one a space. All replies
        // of a port together have five seconds.
        private static string Reply(Stream stream, Stopwatch watch, string code) {
            var text = new StringBuilder();
            var one = new byte[1];
            for (int start = 0; text.Length < 8192; ) {
                int left = (int)(5000 - watch.ElapsedMilliseconds);
                if (left <= 0) throw new TimeoutException();
                var read = stream.ReadAsync(one, 0, 1);
                WaitFor(read, left);
                if (read.Result == 0) break;
                text.Append((char)one[0]);
                if (one[0] != '\n') continue;
                string line = text.ToString(start, text.Length - start);
                if (line.StartsWith(code + " ", StringComparison.Ordinal)) return text.ToString();
                if (!line.StartsWith(code + "-", StringComparison.Ordinal)) break;
                start = text.Length;
            }
            throw new IOException();
        }

        private static void WaitFor(Task operation, int timeoutMs) {
            // A completed operation can be shared. Wait without taking ownership
            // of its wait handle; unwrap faults for the TLS classifier above.
            if (Task.WaitAny(new[] { operation }, timeoutMs) >= 0) {
                operation.GetAwaiter().GetResult();
                return;
            }
            // The caller disposes the stream/client on timeout, aborting pending
            // I/O. Observe its eventual fault without waiting another timeout.
            operation.ContinueWith(t => t.Exception.Handle(e => true), CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            throw new TimeoutException();
        }

        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr crypt, uint flags, string name);
        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CertCloseStore(IntPtr store, uint flags);
        [DllImport("crypt32.dll", ExactSpelling = true)]
        private static extern uint CertGetNameStringW(IntPtr certificate, uint type, uint flags, IntPtr param, IntPtr name, uint size);
    }
}
