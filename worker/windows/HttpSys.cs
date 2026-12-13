using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Vernimp.Windows {
    public sealed class HttpSysWriteRefusedException : InvalidOperationException {
        public string Reason { get; private set; }
        internal HttpSysWriteRefusedException(string reason) : base("HTTP.sys registration change refused before writing.") {
            Reason = reason;
        }
    }

    public sealed class HttpSysEntry {
        public bool Found;
        public byte[] Hash;
        public string Store;
        public string Name;
        public int Port;
        public string Mode;
        // The application ID of the entry's owner, lower-case 'D' format; empty when absent.
        public string AppId;
        internal uint CertCheckMode, FreshnessTime, RetrievalTimeout, Flags;
        internal string CtlIdentifier, CtlStoreName;

        // Compare and journal a digest of the standard SSL settings without exposing CTL names.
        public string Policy {
            get {
                if (!Found) return "";
                using (var buffer = new MemoryStream())
                using (var writer = new BinaryWriter(buffer))
                using (var sha = SHA256.Create()) {
                    writer.Write(CertCheckMode);
                    writer.Write(FreshnessTime);
                    writer.Write(RetrievalTimeout);
                    writer.Write(Flags);
                    writer.Write(CtlIdentifier ?? "");
                    writer.Write(CtlStoreName ?? "");
                    writer.Flush();
                    return BitConverter.ToString(sha.ComputeHash(buffer.ToArray())).Replace("-", "").ToLowerInvariant();
                }
            }
        }
    }

    // Reads and changes the exact HTTP.sys SSL registration for an IIS binding.
    // The agent checks the IIS selector, sharing, RD Gateway ports and neighboring
    // registrations before calling a mutation method.
    public static class HttpSys {
        private const int ErrorFileNotFound = 2, ErrorInsufficientBuffer = 122, ErrorNotFound = 1168, ErrorMoreData = 234;
        private const uint InitializeConfig = 2;
        private const int ConfigSslCertInfo = 1; // HttpServiceConfigSSLCertInfo
        private const int ConfigSslSniCertInfo = 5; // HttpServiceConfigSslSniCertInfo
        private const int ConfigSslCcsCertInfo = 6; // HttpServiceConfigSslCcsCertInfo
        private const int QueryExact = 0;        // HttpServiceConfigQueryExact
        private const int QueryNext = 1;
        private static readonly Guid IisAppId = new Guid("4dc3e181-e14b-4a21-b022-59fc669b0914");

        [StructLayout(LayoutKind.Sequential)] private struct Version { public ushort Major, Minor; }
        [StructLayout(LayoutKind.Sequential)] private struct SslKey { public IntPtr IpPort; }
        [StructLayout(LayoutKind.Sequential)] private struct SslQuery { public int QueryDesc; public SslKey Key; public uint Token; }
        [StructLayout(LayoutKind.Sequential)] private struct SslParam {
            public int HashLength;
            public IntPtr Hash;
            public Guid AppId;
            public IntPtr StoreName;
            public uint DefaultCertCheckMode;
            public uint DefaultRevocationFreshnessTime, DefaultRevocationUrlRetrievalTimeout;
            public IntPtr DefaultCtlIdentifier, DefaultCtlStoreName;
            public uint DefaultFlags;
        }
        [StructLayout(LayoutKind.Sequential)] private struct SslSet { public SslKey Key; public SslParam Param; }
        // SOCKADDR_STORAGE as ws2def.h defines it: the family, padding to the 64-bit
        // alignment member, that member, and padding to 128 bytes.
        [StructLayout(LayoutKind.Sequential)] private struct SockAddrStorage {
            public ushort Family;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public byte[] Pad1;
            public long Align;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 112)] public byte[] Pad2;
        }
        // HTTP_SERVICE_CONFIG_SSL_SNI_KEY, _QUERY and _SET from http.h.
        [StructLayout(LayoutKind.Sequential)] private struct SniKey { public SockAddrStorage IpPort; public IntPtr Host; }
        [StructLayout(LayoutKind.Sequential)] private struct SniQuery { public int QueryDesc; public SniKey Key; public uint Token; }
        [StructLayout(LayoutKind.Sequential)] private struct SniSet { public SniKey Key; public SslParam Param; }
        [StructLayout(LayoutKind.Sequential)] private struct CcsQuery { public int QueryDesc; public SockAddrStorage Key; public uint Token; }
        [StructLayout(LayoutKind.Sequential)] private struct CcsSet { public SockAddrStorage Key; public SslParam Param; }

        // SOCKADDR_IN or SOCKADDR_IN6 for the endpoint, as native memory.
        private static IntPtr Address(IPAddress address, int port, out int size) {
            byte[] bytes = address.GetAddressBytes();
            byte[] raw;
            if (address.AddressFamily == AddressFamily.InterNetwork) {
                size = 16; raw = new byte[size];
                raw[0] = 2; // AF_INET
                raw[2] = (byte)(port >> 8); raw[3] = (byte)port;
                Array.Copy(bytes, 0, raw, 4, 4);
            } else if (address.AddressFamily == AddressFamily.InterNetworkV6) {
                size = 28; raw = new byte[size];
                raw[0] = 23; // AF_INET6
                raw[2] = (byte)(port >> 8); raw[3] = (byte)port;
                Array.Copy(bytes, 0, raw, 8, 16);
            } else throw new InvalidOperationException("http_sys_address");
            IntPtr memory = Marshal.AllocHGlobal(size);
            Marshal.Copy(raw, 0, memory, size);
            return memory;
        }

        public static HttpSysEntry Query(string ip, int port) {
            IPAddress address;
            if (port < 1 || port > 65535 || !IPAddress.TryParse(ip, out address) || address.IsIPv6LinkLocal) throw new InvalidOperationException("http_sys_address");
            IntPtr endpoint = IntPtr.Zero, input = IntPtr.Zero;
            try {
                int size;
                endpoint = Address(address, port, out size);
                var query = new SslQuery { QueryDesc = QueryExact, Key = new SslKey { IpPort = endpoint }, Token = 0 };
                int inputSize = Marshal.SizeOf(typeof(SslQuery));
                input = Marshal.AllocHGlobal(inputSize);
                Marshal.StructureToPtr(query, input, false);
                return Run(ConfigSslCertInfo, input, inputSize);
            } finally {
                if (input != IntPtr.Zero) Marshal.FreeHGlobal(input);
                if (endpoint != IntPtr.Zero) Marshal.FreeHGlobal(endpoint);
            }
        }

        // The hostname:port entry that HTTP.sys uses for clients sending this server name.
        public static HttpSysEntry QuerySni(string host, int port) {
            if (port < 1 || port > 65535 || String.IsNullOrEmpty(host) || host.Length > 253 || host.IndexOf('\0') >= 0) throw new InvalidOperationException("http_sys_address");
            IntPtr name = IntPtr.Zero, input = IntPtr.Zero;
            try {
                name = Marshal.StringToHGlobalUni(host);
                int inputSize;
                input = SniInput(name, port, out inputSize);
                return Run(ConfigSslSniCertInfo, input, inputSize);
            } finally {
                if (input != IntPtr.Zero) Marshal.FreeHGlobal(input);
                if (name != IntPtr.Zero) Marshal.FreeHGlobal(name);
            }
        }

        // RRAS and RD Web Access share the port with arbitrary other HTTP.sys
        // users. Enumerate IP, SNI and central-store bindings before a role
        // cmdlet, including entries unknown to IIS.
        public static HttpSysEntry[] List(int port) {
            var entries = new List<HttpSysEntry>();
            foreach (int kind in new[] { ConfigSslCertInfo, ConfigSslSniCertInfo, ConfigSslCcsCertInfo }) {
                bool complete = false;
                for (uint token = 0; token < 1024; token++) {
                    object query;
                    if (kind == ConfigSslCertInfo) query = new SslQuery { QueryDesc = QueryNext, Token = token };
                    else if (kind == ConfigSslSniCertInfo) query = new SniQuery { QueryDesc = QueryNext, Key = SniEndpoint(IntPtr.Zero, 0), Token = token };
                    else query = new CcsQuery { QueryDesc = QueryNext, Key = SniEndpoint(IntPtr.Zero, 0).IpPort, Token = token };
                    int size = Marshal.SizeOf(query);
                    IntPtr input = Marshal.AllocHGlobal(size);
                    try {
                        Marshal.StructureToPtr(query, input, false);
                        HttpSysEntry entry = Run(kind, input, size, true);
                        if (!entry.Found) { complete = true; break; }
                        // Port zero is the read-only inventory of every registration.
                        if (port == 0 || entry.Port == port) entries.Add(entry);
                    } finally { Marshal.FreeHGlobal(input); }
                }
                if (!complete) throw new InvalidOperationException("http_sys_query_limit");
            }
            return entries.ToArray();
        }

        // HTTP_SERVICE_CONFIG_SSL_SNI_QUERY as native memory; the caller frees it. The key's
        // address must be the IPv4 wildcard: family AF_INET, the port in network byte order, zeros.
        private static IntPtr SniInput(IntPtr host, int port, out int size) {
            var query = new SniQuery { QueryDesc = QueryExact, Key = SniEndpoint(host, port), Token = 0 };
            size = Marshal.SizeOf(typeof(SniQuery));
            IntPtr memory = Marshal.AllocHGlobal(size);
            Marshal.StructureToPtr(query, memory, false);
            return memory;
        }

        private static SniKey SniEndpoint(IntPtr host, int port) {
            var endpoint = new SockAddrStorage { Family = 2, Pad1 = new byte[6], Align = 0, Pad2 = new byte[112] };
            endpoint.Pad1[0] = (byte)(port >> 8);
            endpoint.Pad1[1] = (byte)port;
            return new SniKey { IpPort = endpoint, Host = host };
        }

        public static void SetIisCertificate(string name, bool sni, int port, HttpSysEntry expected, byte[] hash) {
            if (hash == null || hash.Length != 20) throw new HttpSysWriteRefusedException("binding_invalid_hash");
            if (expected == null) throw new HttpSysWriteRefusedException("binding_http_sys_unreadable");
            // A new specific address or hostname could shadow another application's registration.
            if (!expected.Found && (sni || name != "0.0.0.0")) {
                throw new HttpSysWriteRefusedException(sni ? "binding_http_sys_absent_sni" : "binding_http_sys_absent_specific_ip");
            }
            ChangeIisCertificate(name, sni, port, expected, hash);
        }

        public static void RemoveCreatedIisWildcard(int port, HttpSysEntry expected) {
            // The caller must have checked the journal for a verified creation.
            if (expected == null || !expected.Found) throw new HttpSysWriteRefusedException("binding_previous_mismatch");
            ChangeIisCertificate("0.0.0.0", false, port, expected, null);
        }

        private static void ChangeIisCertificate(string name, bool sni, int port, HttpSysEntry expected, byte[] hash) {
            // Recheck at the native boundary. HTTP.sys has no compare-and-set or
            // compare-and-delete, so this still requires exclusive administrative use.
            HttpSysEntry current;
            try {
                current = sni ? QuerySni(name, port) : Query(name, port);
            } catch (InvalidOperationException) {
                throw new HttpSysWriteRefusedException("binding_http_sys_unreadable");
            }
            AssertIisRegistration(expected, current);

            var version = new Version { Major = 1, Minor = 0 };
            int result = HttpInitialize(version, InitializeConfig, IntPtr.Zero);
            if (result != 0) throw new HttpSysWriteRefusedException("binding_http_sys_unreadable");
            IntPtr endpoint = IntPtr.Zero, input = IntPtr.Zero, thumbprint = IntPtr.Zero;
            IntPtr store = IntPtr.Zero, ctlIdentifier = IntPtr.Zero, ctlStore = IntPtr.Zero;
            try {
                var param = new SslParam();
                if (hash != null) {
                    thumbprint = Marshal.AllocHGlobal(hash.Length);
                    Marshal.Copy(hash, 0, thumbprint, hash.Length);
                    store = Marshal.StringToHGlobalUni(String.IsNullOrEmpty(current.Store) ? "MY" : current.Store);
                    ctlIdentifier = Marshal.StringToHGlobalUni(current.CtlIdentifier);
                    ctlStore = Marshal.StringToHGlobalUni(current.CtlStoreName);
                    param = CertificateParameters(current, hash.Length, thumbprint, store, ctlIdentifier, ctlStore);
                }
                int size;
                int configId;
                if (sni) {
                    endpoint = Marshal.StringToHGlobalUni(name);
                    var set = new SniSet { Key = SniEndpoint(endpoint, port), Param = param };
                    size = Marshal.SizeOf(typeof(SniSet));
                    input = Marshal.AllocHGlobal(size);
                    Marshal.StructureToPtr(set, input, false);
                    configId = ConfigSslSniCertInfo;
                } else {
                    int addressSize;
                    endpoint = Address(IPAddress.Parse(name), port, out addressSize);
                    var set = new SslSet { Key = new SslKey { IpPort = endpoint }, Param = param };
                    size = Marshal.SizeOf(typeof(SslSet));
                    input = Marshal.AllocHGlobal(size);
                    Marshal.StructureToPtr(set, input, false);
                    configId = ConfigSslCertInfo;
                }
                if (hash == null) result = HttpDeleteServiceConfiguration(IntPtr.Zero, configId, input, size, IntPtr.Zero);
                else if (current.Found) result = HttpUpdateServiceConfiguration(IntPtr.Zero, configId, input, size, IntPtr.Zero);
                else result = HttpSetServiceConfiguration(IntPtr.Zero, configId, input, size, IntPtr.Zero);
                if (result != 0) throw new Win32Exception(result);
            } finally {
                foreach (var pointer in new[] { input, endpoint, thumbprint, store, ctlIdentifier, ctlStore }) {
                    Marshal.FreeHGlobal(pointer);
                }
                HttpTerminate(InitializeConfig, IntPtr.Zero);
            }
        }

        private static void AssertIisRegistration(HttpSysEntry expected, HttpSysEntry actual) {
            if (actual.Found) {
                if (actual.AppId != IisAppId.ToString("D")) throw new HttpSysWriteRefusedException("binding_http_sys_foreign_owner");
                if (!String.IsNullOrEmpty(actual.Store) && !String.Equals(actual.Store, "My", StringComparison.OrdinalIgnoreCase)) {
                    throw new HttpSysWriteRefusedException("binding_other_store");
                }
            }
            if (!SameRegistration(expected, actual)) throw new HttpSysWriteRefusedException("binding_previous_mismatch");
        }

        private static bool SameRegistration(HttpSysEntry expected, HttpSysEntry actual) {
            if (expected.Found != actual.Found) return false;
            if (!actual.Found) return true;
            return expected.AppId == actual.AppId &&
                String.Equals(expected.Store, actual.Store, StringComparison.OrdinalIgnoreCase) &&
                BitConverter.ToString(expected.Hash) == BitConverter.ToString(actual.Hash) &&
                expected.Policy == actual.Policy;
        }

        private static SslParam CertificateParameters(HttpSysEntry current, int length, IntPtr hash, IntPtr store, IntPtr ctlIdentifier, IntPtr ctlStore) {
            return new SslParam {
                HashLength = length,
                Hash = hash,
                AppId = IisAppId,
                StoreName = store,
                DefaultCertCheckMode = current.CertCheckMode,
                DefaultRevocationFreshnessTime = current.FreshnessTime,
                DefaultRevocationUrlRetrievalTimeout = current.RetrievalTimeout,
                DefaultCtlIdentifier = ctlIdentifier,
                DefaultCtlStoreName = ctlStore,
                DefaultFlags = current.Flags
            };
        }

        private static HttpSysEntry Run(int configId, IntPtr input, int inputSize, bool list = false) {
            var version = new Version { Major = 1, Minor = 0 };
            int initialized = HttpInitialize(version, InitializeConfig, IntPtr.Zero);
            if (initialized != 0) throw new InvalidOperationException("http_sys_initialize");
            IntPtr output = IntPtr.Zero;
            try {
                int outputSize = 1024;
                for (int attempt = 0; attempt < 4; attempt++) {
                    output = Marshal.AllocHGlobal(outputSize);
                    int returned;
                    int result = HttpQueryServiceConfiguration(IntPtr.Zero, configId, input, inputSize, output, outputSize, out returned, IntPtr.Zero);
                    // Check what HTTP.sys says it wrote, where it says so, not what was allocated.
                    if (result == 0) {
                        if (returned < 0 || returned > outputSize) throw new InvalidOperationException("http_sys_query");
                        int size = returned > 0 ? returned : outputSize;
                        return list ? DecodeEndpoint(configId, output, size) : Decode(configId, output, size);
                    }
                    if (result == ErrorFileNotFound || result == ErrorNotFound || (list && result == 259)) return new HttpSysEntry { Found = false, Hash = new byte[0], Store = "", AppId = "" };
                    Marshal.FreeHGlobal(output); output = IntPtr.Zero;
                    if (result != ErrorInsufficientBuffer && result != ErrorMoreData) throw new InvalidOperationException("http_sys_query");
                    if (returned <= outputSize || returned > 65536) throw new InvalidOperationException("http_sys_query");
                    outputSize = returned;
                }
                throw new InvalidOperationException("http_sys_query");
            } finally {
                if (output != IntPtr.Zero) Marshal.FreeHGlobal(output);
                HttpTerminate(InitializeConfig, IntPtr.Zero);
            }
        }

        // The configuration ID decides the output structure: the SNI set has a longer key.
        private static HttpSysEntry Decode(int configId, IntPtr buffer, int length) {
            Type type = configId == ConfigSslSniCertInfo ? typeof(SniSet) : typeof(SslSet);
            if (length < Marshal.SizeOf(type)) throw new InvalidOperationException("http_sys_query");
            object set = Marshal.PtrToStructure(buffer, type);
            return Entry(configId == ConfigSslSniCertInfo ? ((SniSet)set).Param : ((SslSet)set).Param);
        }

        private static HttpSysEntry DecodeEndpoint(int kind, IntPtr buffer, int length) {
            HttpSysEntry entry;
            if (kind == ConfigSslCertInfo) {
                if (length < Marshal.SizeOf(typeof(SslSet))) throw new InvalidOperationException("http_sys_query");
                var set = (SslSet)Marshal.PtrToStructure(buffer, typeof(SslSet));
                int family = Marshal.ReadInt16(CheckedPointer(buffer, length, set.Key.IpPort, 4));
                int offset = family == 2 ? 4 : family == 23 ? 8 : 0;
                if (offset == 0) throw new InvalidOperationException("http_sys_query");
                byte[] ip = new byte[family == 2 ? 4 : 16];
                Marshal.Copy(CheckedPointer(buffer, length, IntPtr.Add(set.Key.IpPort, offset), ip.Length), ip, 0, ip.Length);
                entry = Entry(set.Param);
                entry.Mode = "ip";
                entry.Name = new IPAddress(ip).ToString();
                entry.Port = (Marshal.ReadByte(set.Key.IpPort, 2) << 8) | Marshal.ReadByte(set.Key.IpPort, 3);
            } else if (kind == ConfigSslSniCertInfo) {
                if (length < Marshal.SizeOf(typeof(SniSet))) throw new InvalidOperationException("http_sys_query");
                var set = (SniSet)Marshal.PtrToStructure(buffer, typeof(SniSet));
                var chars = new List<char>();
                for (int i = 0; i <= 253; i++) {
                    char c = (char)Marshal.ReadInt16(CheckedPointer(buffer, length, IntPtr.Add(set.Key.Host, i * 2), 2));
                    if (c == 0) break;
                    chars.Add(c);
                }
                if (chars.Count == 0 || chars.Count > 253) throw new InvalidOperationException("http_sys_query");
                entry = Entry(set.Param);
                entry.Mode = "sni";
                entry.Name = new String(chars.ToArray());
                entry.Port = (set.Key.IpPort.Pad1[0] << 8) | set.Key.IpPort.Pad1[1];
            } else {
                if (length < Marshal.SizeOf(typeof(CcsSet))) throw new InvalidOperationException("http_sys_query");
                var set = (CcsSet)Marshal.PtrToStructure(buffer, typeof(CcsSet));
                entry = Entry(set.Param);
                entry.Mode = "ccs";
                entry.Name = "";
                entry.Port = (set.Key.Pad1[0] << 8) | set.Key.Pad1[1];
            }
            if (entry.Port == 0) throw new InvalidOperationException("http_sys_query");
            return entry;
        }

        private static IntPtr CheckedPointer(IntPtr buffer, int length, IntPtr pointer, int bytes) {
            long offset = pointer.ToInt64() - buffer.ToInt64();
            if (offset < 0 || offset > length - bytes) throw new InvalidOperationException("http_sys_query");
            return pointer;
        }

        private static HttpSysEntry Entry(SslParam param) {
            if (param.HashLength < 0 || param.HashLength > 64) throw new InvalidOperationException("http_sys_query");
            var hash = new byte[param.HashLength];
            if (hash.Length > 0) {
                if (param.Hash == IntPtr.Zero) throw new InvalidOperationException("http_sys_query");
                Marshal.Copy(param.Hash, hash, 0, hash.Length);
            }
            string store = param.StoreName == IntPtr.Zero ? "" : Marshal.PtrToStringUni(param.StoreName);
            return new HttpSysEntry {
                Found = true, Hash = hash, Store = store, AppId = param.AppId.ToString("D"),
                CertCheckMode = param.DefaultCertCheckMode, FreshnessTime = param.DefaultRevocationFreshnessTime,
                RetrievalTimeout = param.DefaultRevocationUrlRetrievalTimeout, Flags = param.DefaultFlags,
                CtlIdentifier = Marshal.PtrToStringUni(param.DefaultCtlIdentifier),
                CtlStoreName = Marshal.PtrToStringUni(param.DefaultCtlStoreName)
            };
        }

        [DllImport("httpapi.dll")] private static extern int HttpInitialize(Version version, uint flags, IntPtr reserved);
        [DllImport("httpapi.dll")] private static extern int HttpTerminate(uint flags, IntPtr reserved);
        [DllImport("httpapi.dll")] private static extern int HttpQueryServiceConfiguration(IntPtr service, int configId, IntPtr input, int inputLength, IntPtr output, int outputLength, out int returnLength, IntPtr overlapped);
        [DllImport("httpapi.dll")] private static extern int HttpSetServiceConfiguration(IntPtr service, int configId, IntPtr input, int length, IntPtr overlapped);
        [DllImport("httpapi.dll")] private static extern int HttpUpdateServiceConfiguration(IntPtr service, int configId, IntPtr input, int length, IntPtr overlapped);
        [DllImport("httpapi.dll")] private static extern int HttpDeleteServiceConfiguration(IntPtr service, int configId, IntPtr input, int length, IntPtr overlapped);
    }
}
