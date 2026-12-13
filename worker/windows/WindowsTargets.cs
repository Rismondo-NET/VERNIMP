using System;
using System.ComponentModel;
using System.IO;
using Microsoft.Win32.SafeHandles;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Vernimp.Windows {
    // Read only the collector's fixed file in the protected worker directory.
    // Pin metadata and contents to the same non-following, read-only handle.
    public static class RoleObservation {
        [StructLayout(LayoutKind.Sequential)]
        private struct FileInfo {
            public uint Attributes, CreatedLow, CreatedHigh, AccessLow, AccessHigh,
                WrittenLow, WrittenHigh, Serial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfo info);

        public static byte[] Read(string directory, string provider, DateTime utc) {
            string name;
            switch (provider) {
                case "tomcat": name = "tomcat-inventory.json"; break;
                case "exchange": name = "exchange-inventory.json"; break;
                case "rds_role": name = "rds-inventory.json"; break;
                default: throw new ArgumentException();
            }
            const uint OpenExisting = 3, OpenReparsePoint = 0x00200000, ReadOnly = 0x80000000;
            using (var file = CreateFileW(Path.Combine(directory, name), ReadOnly, (uint)FileShare.Read,
                IntPtr.Zero, OpenExisting, OpenReparsePoint, IntPtr.Zero)) {
                if (file.IsInvalid) {
                    if (Marshal.GetLastWin32Error() == 2) return null;
                    throw new IOException();
                }
                FileInfo info;
                if (!GetFileInformationByHandle(file, out info) ||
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

        public static byte[] ReadTrustedDirectoryLeaf(string name, int port) {
            if (String.IsNullOrEmpty(name) || (port != 636 && port != 3269)) throw new ArgumentException();
            return LocalLeaf(name, port, null); // SslStream's standard host and chain checks
        }

        private static byte[] LocalLeaf(string name, int port, RemoteCertificateValidationCallback validation) {
            using (var client = new TcpClient(AddressFamily.InterNetwork)) {
                IAsyncResult connect = client.BeginConnect(IPAddress.Loopback, port, null, null);
                using (var wait = connect.AsyncWaitHandle) {
                    if (!wait.WaitOne(2500)) throw new TimeoutException();
                    client.EndConnect(connect);
                }
                using (var tls = new SslStream(client.GetStream(), false, validation)) {
                    IAsyncResult handshake = tls.BeginAuthenticateAsClient(name, new X509CertificateCollection(), SslProtocols.None, false, null, null);
                    using (var wait = handshake.AsyncWaitHandle) {
                        if (!wait.WaitOne(4000)) throw new TimeoutException();
                        tls.EndAuthenticateAsClient(handshake);
                    }
                    if (tls.RemoteCertificate == null) throw new InvalidOperationException();
                    return tls.RemoteCertificate.GetRawCertData();
                }
            }
        }

        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr crypt, uint flags, string name);
        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CertCloseStore(IntPtr store, uint flags);
        [DllImport("crypt32.dll", ExactSpelling = true)]
        private static extern uint CertGetNameStringW(IntPtr certificate, uint type, uint flags, IntPtr param, IntPtr name, uint size);
    }
}
