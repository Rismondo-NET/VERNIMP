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
        // A digest of the extended settings (HttpSys.ReadExtended); null when they were not read.
        public string Extended;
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

        // The standard SSL settings as they are, to put them back later (HttpSys.RestoreAppSettings).
        // They are no secrets: netsh http show sslcert shows them to every user.
        public string Settings {
            get {
                using (var buffer = new MemoryStream())
                using (var writer = new BinaryWriter(buffer)) {
                    foreach (uint number in new[] { CertCheckMode, FreshnessTime, RetrievalTimeout, Flags }) writer.Write(number);
                    writer.Write(CtlIdentifier ?? "");
                    writer.Write(CtlStoreName ?? "");
                    writer.Flush();
                    return Convert.ToBase64String(buffer.ToArray());
                }
            }
        }

        // No standard setting differs from what a registration has that names only its certificate.
        public bool Plain {
            get { return (CertCheckMode | FreshnessTime | RetrievalTimeout | Flags) == 0 && String.IsNullOrEmpty(CtlIdentifier) && String.IsNullOrEmpty(CtlStoreName); }
        }

        internal static HttpSysEntry FromSettings(string settings) {
            try {
                using (var buffer = new MemoryStream(Convert.FromBase64String(settings)))
                using (var reader = new BinaryReader(buffer)) {
                    var entry = new HttpSysEntry {
                        CertCheckMode = reader.ReadUInt32(), FreshnessTime = reader.ReadUInt32(), RetrievalTimeout = reader.ReadUInt32(), Flags = reader.ReadUInt32()
                    };
                    string identifier = reader.ReadString(), store = reader.ReadString();
                    entry.CtlIdentifier = identifier.Length == 0 ? null : identifier;
                    entry.CtlStoreName = store.Length == 0 ? null : store;
                    if (buffer.Position == buffer.Length) return entry;
                }
            } catch (Exception) { }
            throw new HttpSysWriteRefusedException("binding_http_sys_unreadable");
        }
    }

    // A URL reservation: the prefix, its port, and who may listen on it, as SDDL.
    public sealed class HttpSysUrl {
        public string Url, Sddl;
        public int Port;
    }

    // Reads and changes the exact HTTP.sys SSL registration for an IIS binding or a named application.
    // The agent checks the IIS selector, sharing, RD Gateway ports and neighboring
    // registrations before calling a mutation method.
    public static class HttpSys {
        private const int ErrorFileNotFound = 2, ErrorInsufficientBuffer = 122, ErrorNotFound = 1168, ErrorMoreData = 234;
        private const uint InitializeConfig = 2;
        private const int ConfigSslCertInfo = 1; // HttpServiceConfigSSLCertInfo
        private const int ConfigSslSniCertInfo = 5; // HttpServiceConfigSslSniCertInfo
        private const int ConfigSslCcsCertInfo = 6; // HttpServiceConfigSslCcsCertInfo
        private const int ConfigUrlAclInfo = 2; // HttpServiceConfigUrlAclInfo
        private const int QueryExact = 0;        // HttpServiceConfigQueryExact
        private const int QueryNext = 1;
        private static readonly Guid IisAppId = new Guid("4dc3e181-e14b-4a21-b022-59fc669b0914");
        // Registrations of Windows roles, as in WorkerHttpSysOwners (Services.ps1).
        private static readonly string[] RoleAppIds = {
            "4dc3e181-e14b-4a21-b022-59fc669b0914", "afebb9ad-9b97-4a91-9ab5-daf4d59122f6", "ba195980-cd49-458b-9e23-c84ee0adcd75",
            "5d89a20c-beab-4389-9447-324788eb944a", "f955c070-e044-456c-ac00-e9e4275b3f04", "5d8e2743-ef20-4d38-8751-7e400f200e65"
        };
        // The extended settings of an entry (HTTP_SERVICE_CONFIG_SSL_PARAM_EX in http.h). The SDK for
        // build 18362 has the three IDs and the types 0 and 1, the SDK for build 26100 the types 0 to 6.
        // The fields take 24 bytes in the first and 32 bytes in the second. Types 0 and 1 can come in
        // either layout: what they use is in the first 24 bytes.
        private const int ConfigSslCertInfoEx = 8, ConfigSslSniCertInfoEx = 9, ConfigSslCcsCertInfoEx = 10;
        private const int ExtendedTypes = 7, ExtendedSessionTicketKeys = 5, ExtendedParamSize = 32, ExtendedFirstParamSize = 24;
        private const int ErrorNotSupported = 50, ErrorInvalidParameter = 87;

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
        // HTTP_SERVICE_CONFIG_URLACL_QUERY and _SET.
        [StructLayout(LayoutKind.Sequential)] private struct UrlQuery { public int QueryDesc; public IntPtr Prefix; public uint Token; }
        [StructLayout(LayoutKind.Sequential)] private struct UrlSet { public IntPtr Prefix; public IntPtr Sddl; }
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

        // HTTP_SERVICE_CONFIG_SSL_QUERY_EX, _CCS_QUERY_EX and _SNI_QUERY_EX. The address is embedded.
        [StructLayout(LayoutKind.Sequential)] private struct AddressQueryEx { public int QueryDesc; public SockAddrStorage Key; public uint Token; public int ParamType; }
        [StructLayout(LayoutKind.Sequential)] private struct SniQueryEx { public int QueryDesc; public SniKey Key; public uint Token; public int ParamType; }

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

        // Every URL reservation of one port, HTTPS or not. Read-only.
        public static HttpSysUrl[] ListUrls(int port) {
            if (port < 1 || port > 65535) throw new InvalidOperationException("http_sys_address");
            var urls = new List<HttpSysUrl>();
            for (uint token = 0; token < 4096; token++) {
                int size = Marshal.SizeOf(typeof(UrlQuery));
                IntPtr input = Marshal.AllocHGlobal(size);
                try {
                    Marshal.StructureToPtr(new UrlQuery { QueryDesc = QueryNext, Token = token }, input, false);
                    HttpSysUrl found = null;
                    if (!Query(ConfigUrlAclInfo, input, size, true, (output, length) => { found = DecodeUrl(output, length); })) return urls.ToArray();
                    if (found.Port == port) urls.Add(found);
                } finally { Marshal.FreeHGlobal(input); }
            }
            throw new InvalidOperationException("http_sys_query_limit");
        }

        private static HttpSysUrl DecodeUrl(IntPtr buffer, int length) {
            if (length < Marshal.SizeOf(typeof(UrlSet))) throw new InvalidOperationException("http_sys_query");
            var set = (UrlSet)Marshal.PtrToStructure(buffer, typeof(UrlSet));
            var url = new HttpSysUrl { Url = Text(buffer, length, set.Prefix), Sddl = Text(buffer, length, set.Sddl) };
            // scheme://host:port/path. The host can be +, *, a name, an IPv4 address or [an IPv6 address].
            int host = url.Url.IndexOf("://", StringComparison.Ordinal) + 3;
            int path = host < 3 ? -1 : url.Url.IndexOf('/', host);
            int colon = path < 0 ? -1 : url.Url.LastIndexOf(':', path - 1);
            if (colon < host || !Int32.TryParse(url.Url.Substring(colon + 1, path - colon - 1), System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out url.Port) || url.Port < 1 || url.Port > 65535) throw new InvalidOperationException("http_sys_query");
            return url;
        }

        private static string Text(IntPtr buffer, int length, IntPtr start) {
            var text = new System.Text.StringBuilder();
            for (int i = 0; ; i++) {
                char c = (char)Marshal.ReadInt16(CheckedPointer(buffer, length, IntPtr.Add(start, i * 2), 2));
                if (c == 0) return text.ToString();
                text.Append(c);
            }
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

        // A digest of the extended settings of one existing entry: HTTP/2 window and limits, performance,
        // TLS restrictions, error headers, session ticket keys and additional certificates. The values
        // stay here, because ticket keys are secret. "" means that this Windows version has no such
        // settings. The digest is followed by ":unread=" and the types that Windows has but does not
        // return (CombineExtended). Any other setting that cannot be read is an exception.
        public static string ReadExtended(string mode, string name, int port) {
            if (IntPtr.Size != 8 || port < 1 || port > 65535) throw new InvalidOperationException("http_sys_extended");
            int configId, param;
            IntPtr host = IntPtr.Zero, address = IntPtr.Zero;
            var codes = new int[ExtendedTypes];
            var values = new byte[ExtendedTypes][];
            if (HttpInitialize(new Version { Major = 1, Minor = 0 }, InitializeConfig, IntPtr.Zero) != 0) throw new InvalidOperationException("http_sys_initialize");
            try {
                int addressSize = 0;
                if (mode == "sni") {
                    if (String.IsNullOrEmpty(name) || name.Length > 253 || name.IndexOf('\0') >= 0) throw new InvalidOperationException("http_sys_address");
                    configId = ConfigSslSniCertInfoEx;
                    param = Marshal.SizeOf(typeof(SniKey));
                    host = Marshal.StringToHGlobalUni(name);
                } else if (mode == "ip" || mode == "ccs") {
                    configId = mode == "ip" ? ConfigSslCertInfoEx : ConfigSslCcsCertInfoEx;
                    param = Marshal.SizeOf(typeof(SockAddrStorage));
                    if (mode == "ip") address = Address(IPAddress.Parse(name), port, out addressSize);
                } else throw new InvalidOperationException("http_sys_address");
                for (int type = 0; type < ExtendedTypes; type++) {
                    object query;
                    if (mode == "sni") query = new SniQueryEx { QueryDesc = QueryExact, Key = SniEndpoint(host, port), ParamType = type };
                    else query = new AddressQueryEx { QueryDesc = QueryExact, Key = SniEndpoint(IntPtr.Zero, port).IpPort, ParamType = type };
                    int size = Marshal.SizeOf(query);
                    IntPtr input = Marshal.AllocHGlobal(size);
                    try {
                        Marshal.StructureToPtr(query, input, false);
                        if (address != IntPtr.Zero) {
                            var raw = new byte[addressSize];
                            Marshal.Copy(address, raw, 0, addressSize);
                            Marshal.Copy(raw, 0, IntPtr.Add(input, Marshal.OffsetOf(typeof(AddressQueryEx), "Key").ToInt32()), addressSize);
                        }
                        // Read twice, at two addresses. An answer that is not the same cannot be compared later.
                        IntPtr first = IntPtr.Zero;
                        try {
                            int code;
                            byte[] again;
                            codes[type] = QueryExtended(configId, input, size, param, type, out first, out values[type]);
                            IntPtr second = IntPtr.Zero;
                            try { code = QueryExtended(configId, input, size, param, type, out second, out again); }
                            finally { Marshal.FreeHGlobal(second); }
                            if (code != codes[type] || BitConverter.ToString(again) != BitConverter.ToString(values[type])) throw new InvalidOperationException("http_sys_extended");
                        } finally { Marshal.FreeHGlobal(first); }
                    } finally { Marshal.FreeHGlobal(input); }
                }
            } finally {
                Marshal.FreeHGlobal(host);
                Marshal.FreeHGlobal(address);
                HttpTerminate(InitializeConfig, IntPtr.Zero);
            }
            return CombineExtended(Environment.OSVersion.Version.Build, codes, values);
        }

        // One answer. The caller frees the buffer, which is cleared here.
        private static int QueryExtended(int configId, IntPtr input, int inputSize, int param, int type, out IntPtr output, out byte[] value) {
            int size = 1024;
            value = new byte[0];
            output = IntPtr.Zero;
            for (int attempt = 0; attempt < 4; attempt++) {
                output = Marshal.AllocHGlobal(size);
                var answer = new byte[size];
                Marshal.Copy(answer, 0, output, size);
                int returned;
                int result = HttpQueryServiceConfiguration(IntPtr.Zero, configId, input, inputSize, output, size, out returned, IntPtr.Zero);
                if (result == 0) {
                    try {
                        Marshal.Copy(output, answer, 0, size);
                        value = DecodeExtended(answer, returned, output.ToInt64(), param, type);
                    } finally {
                        Array.Clear(answer, 0, size);
                        Marshal.Copy(answer, 0, output, size);
                    }
                    return 0;
                }
                if (result != ErrorInsufficientBuffer && result != ErrorMoreData) return result;
                if (returned <= size || returned > 65536) throw new InvalidOperationException("http_sys_extended");
                Marshal.FreeHGlobal(output);
                output = IntPtr.Zero;
                size = returned;
            }
            throw new InvalidOperationException("http_sys_extended");
        }

        // The part of an answer that does not depend on where it was written: the defined fields, then
        // everything after them, with each pointer into the answer replaced by its offset.
        private static byte[] DecodeExtended(byte[] answer, int length, long address, int param, int type) {
            int fields = length - param;
            // Nothing follows the fields of an address entry, so a length between the two layouts is
            // a cut answer. The key of an SNI entry has a host name, which follows the fields.
            bool cut = fields < (type < 2 ? ExtendedFirstParamSize : ExtendedParamSize) ||
                (param == Marshal.SizeOf(typeof(SockAddrStorage)) && fields > ExtendedFirstParamSize && fields < ExtendedParamSize);
            if (cut || length > answer.Length || BitConverter.ToInt32(answer, param) != type) {
                throw new InvalidOperationException("http_sys_extended");
            }
            int end = param + ExtendedParamSize;
            using (var buffer = new MemoryStream())
            using (var writer = new BinaryWriter(buffer)) {
                writer.Write(BitConverter.ToUInt64(answer, param + 8)); // Flags
                uint first = BitConverter.ToUInt32(answer, param + 16);
                writer.Write(first);
                // HTTP/2 limits and performance have a second number here. In the others it is padding.
                uint second = type == 1 || type == 2 ? BitConverter.ToUInt32(answer, param + 20) : 0;
                writer.Write(second);
                if (type >= 2) {
                    long pointer = BitConverter.ToInt64(answer, param + 24);
                    // The count or size that belongs to the pointer. Error headers have it after the status code.
                    uint count = type == 2 ? second : type == 4 ? first >> 16 : first;
                    if (pointer == 0 ? count != 0 : pointer < address + end || pointer > address + length) throw new InvalidOperationException("http_sys_extended");
                    writer.Write(pointer == 0 ? 0L : pointer - address);
                    writer.Write(length);
                    for (int at = end; at < length; at += 8) {
                        if (at + 8 <= length) {
                            long word = BitConverter.ToInt64(answer, at);
                            bool inside = word >= address && word <= address + length;
                            writer.Write(inside);
                            writer.Write(inside ? word - address : word);
                        } else writer.Write(answer, at, length - at);
                    }
                }
                writer.Flush();
                return buffer.ToArray();
            }
        }

        // An answer other than success is part of the digest too, so a setting that appears or goes away
        // is a difference. "Not found" is the answer for a setting that is not there. "Not supported"
        // says that Windows does not return it: whether a change keeps it stays unknown, and the result
        // names the type. Windows answers so for session ticket keys on every entry. Such an answer
        // for a type that this version is known to return is an exception.
        private static string CombineExtended(int build, int[] codes, byte[][] values) {
            Func<int, bool> absent = code => code == ErrorInvalidParameter || code == ErrorNotSupported;
            if (build < 18362 && absent(codes[0]) && absent(codes[1])) return "";
            using (var buffer = new MemoryStream())
            using (var writer = new BinaryWriter(buffer))
            using (var sha = SHA256.Create()) {
                var unread = new List<string>();
                for (int type = 0; type < codes.Length; type++) {
                    bool known = build >= (type < 2 ? 18362 : 26100) && type != ExtendedSessionTicketKeys;
                    if (codes[type] != 0 && codes[type] != ErrorNotFound && (known || !absent(codes[type]))) throw new InvalidOperationException("http_sys_extended");
                    if (codes[type] == ErrorNotSupported || (codes[type] == ErrorInvalidParameter && build >= 26100)) {
                        unread.Add(type.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    }
                    writer.Write(codes[type]);
                    writer.Write(values[type].Length);
                    writer.Write(values[type]);
                }
                writer.Flush();
                string digest = BitConverter.ToString(sha.ComputeHash(buffer.ToArray())).Replace("-", "").ToLowerInvariant();
                return unread.Count == 0 ? digest : digest + ":unread=" + String.Join(",", unread.ToArray());
            }
        }

        public static void SetIisCertificate(string name, bool sni, int port, HttpSysEntry expected, byte[] hash) {
            if (hash == null || hash.Length != 20) throw new HttpSysWriteRefusedException("binding_invalid_hash");
            if (expected == null) throw new HttpSysWriteRefusedException("binding_http_sys_unreadable");
            // A new specific address or hostname could shadow another application's registration.
            if (!expected.Found && (sni || name != "0.0.0.0")) {
                throw new HttpSysWriteRefusedException(sni ? "binding_http_sys_absent_sni" : "binding_http_sys_absent_specific_ip");
            }
            ChangeCertificate(IisAppId, name, sni, port, expected, hash);
        }

        // Another application's own registration: only its certificate changes. The entry must exist
        // and keep the application ID the caller names. IIS entries have their own method.
        public static void SetAppCertificate(string appId, string name, bool sni, int port, HttpSysEntry expected, byte[] hash) {
            Guid owner;
            if (!Guid.TryParseExact(appId, "D", out owner) || owner == Guid.Empty || Array.IndexOf(RoleAppIds, owner.ToString("D")) >= 0) {
                throw new HttpSysWriteRefusedException("binding_http_sys_app_reserved");
            }
            if (hash == null || hash.Length != 20) throw new HttpSysWriteRefusedException("binding_invalid_hash");
            if (expected == null || !expected.Found) throw new HttpSysWriteRefusedException("binding_http_sys_app_missing");
            ChangeCertificate(owner, name, sni, port, expected, hash);
        }

        // Puts the standard settings of a named application's registration back. Its certificate stays.
        public static void RestoreAppSettings(string appId, string name, int port, HttpSysEntry expected, string settings) {
            Guid owner;
            if (!Guid.TryParseExact(appId, "D", out owner) || owner == Guid.Empty || Array.IndexOf(RoleAppIds, owner.ToString("D")) >= 0) {
                throw new HttpSysWriteRefusedException("binding_http_sys_app_reserved");
            }
            if (expected == null || !expected.Found) throw new HttpSysWriteRefusedException("binding_http_sys_app_missing");
            ChangeCertificate(owner, name, false, port, expected, expected.Hash, HttpSysEntry.FromSettings(settings));
        }

        // A registration without an application ID, as the setup of the IIS Management Service leaves
        // it. The ID says nothing here, so the caller has to know the owner of the port. It stays empty.
        public static void SetUnnamedCertificate(string name, int port, HttpSysEntry expected, byte[] hash) {
            if (hash == null || hash.Length != 20) throw new HttpSysWriteRefusedException("binding_invalid_hash");
            if (expected == null || !expected.Found) throw new HttpSysWriteRefusedException("binding_http_sys_app_missing");
            ChangeCertificate(Guid.Empty, name, false, port, expected, hash);
        }

        public static void RemoveCreatedIisWildcard(int port, HttpSysEntry expected) {
            // The caller must have checked the journal for a verified creation.
            if (expected == null || !expected.Found) throw new HttpSysWriteRefusedException("binding_previous_mismatch");
            ChangeCertificate(IisAppId, "0.0.0.0", false, port, expected, null);
        }

        private static void ChangeCertificate(Guid owner, string name, bool sni, int port, HttpSysEntry expected, byte[] hash, HttpSysEntry settings = null) {
            // Recheck at the native boundary. HTTP.sys has no compare-and-set or
            // compare-and-delete, so this still requires exclusive administrative use.
            HttpSysEntry current;
            try {
                current = sni ? QuerySni(name, port) : Query(name, port);
            } catch (InvalidOperationException) {
                throw new HttpSysWriteRefusedException("binding_http_sys_unreadable");
            }
            AssertRegistration(owner, expected, current);
            if (hash != null && current.Found) {
                try { current.Extended = ReadExtended(sni ? "sni" : "ip", name, port); }
                catch (InvalidOperationException) { throw new HttpSysWriteRefusedException("binding_http_sys_extended_unreadable"); }
                AssertExtended(expected, current);
            }

            // Without other settings the registration keeps its own.
            if (settings == null) settings = current;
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
                    ctlIdentifier = Marshal.StringToHGlobalUni(settings.CtlIdentifier);
                    ctlStore = Marshal.StringToHGlobalUni(settings.CtlStoreName);
                    param = CertificateParameters(owner, settings, hash.Length, thumbprint, store, ctlIdentifier, ctlStore);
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

        private static void AssertRegistration(Guid owner, HttpSysEntry expected, HttpSysEntry actual) {
            if (actual.Found) {
                if (actual.AppId != owner.ToString("D")) {
                    throw new HttpSysWriteRefusedException(owner == IisAppId ? "binding_http_sys_foreign_owner" : "binding_http_sys_app_missing");
                }
                if (!String.IsNullOrEmpty(actual.Store) && !String.Equals(actual.Store, "My", StringComparison.OrdinalIgnoreCase)) {
                    throw new HttpSysWriteRefusedException("binding_other_store");
                }
            }
            if (!SameRegistration(expected, actual)) throw new HttpSysWriteRefusedException("binding_previous_mismatch");
        }

        private static void AssertExtended(HttpSysEntry expected, HttpSysEntry actual) {
            if (expected.Extended == null || actual.Extended == null) throw new HttpSysWriteRefusedException("binding_http_sys_extended_unreadable");
            if (expected.Extended != actual.Extended) throw new HttpSysWriteRefusedException("binding_previous_mismatch");
        }

        private static bool SameRegistration(HttpSysEntry expected, HttpSysEntry actual) {
            if (expected.Found != actual.Found) return false;
            if (!actual.Found) return true;
            return expected.AppId == actual.AppId &&
                String.Equals(expected.Store, actual.Store, StringComparison.OrdinalIgnoreCase) &&
                BitConverter.ToString(expected.Hash) == BitConverter.ToString(actual.Hash) &&
                expected.Policy == actual.Policy;
        }

        private static SslParam CertificateParameters(Guid owner, HttpSysEntry settings, int length, IntPtr hash, IntPtr store, IntPtr ctlIdentifier, IntPtr ctlStore) {
            return new SslParam {
                HashLength = length,
                Hash = hash,
                AppId = owner,
                StoreName = store,
                DefaultCertCheckMode = settings.CertCheckMode,
                DefaultRevocationFreshnessTime = settings.FreshnessTime,
                DefaultRevocationUrlRetrievalTimeout = settings.RetrievalTimeout,
                DefaultCtlIdentifier = ctlIdentifier,
                DefaultCtlStoreName = ctlStore,
                DefaultFlags = settings.Flags
            };
        }

        private static HttpSysEntry Run(int configId, IntPtr input, int inputSize, bool list = false) {
            HttpSysEntry entry = null;
            bool found = Query(configId, input, inputSize, list, (output, size) => { entry = list ? DecodeEndpoint(configId, output, size) : Decode(configId, output, size); });
            return found ? entry : new HttpSysEntry { Found = false, Hash = new byte[0], Store = "", AppId = "" };
        }

        // One query. False when there is no such entry, or none after the last one of a list.
        private static bool Query(int configId, IntPtr input, int inputSize, bool list, Action<IntPtr, int> decode) {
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
                        decode(output, size);
                        return true;
                    }
                    if (result == ErrorFileNotFound || result == ErrorNotFound || (list && result == 259)) return false;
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
