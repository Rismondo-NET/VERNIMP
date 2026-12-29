using System;
using System.Net.Http;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Vernimp.Windows {
    // Windows key storage interop. The journal reserves the exact key name before
    // NCrypt can persist it. No key material is sent to disk by the worker itself.
    public static class DeliveryKey {
        private const string Provider = "Microsoft Software Key Storage Provider";
        private const uint Machine = 0x20, Silent = 0x40, NoFinalize = 0x400;
        [StructLayout(LayoutKind.Sequential)] private struct Buffer {
            public int Size, Type;
            public IntPtr Data;
        }
        [StructLayout(LayoutKind.Sequential)] private struct BufferDesc {
            public int Version, Count;
            public IntPtr Buffers;
        }
        public sealed class Link {
            public string Container, Provider;
            public uint Type, Flags, KeySpec;
        }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct ProviderInfo {
            public string Container, Provider;
            public uint Type, Flags, ParamsCount;
            public IntPtr Params;
            public uint KeySpec;
        }
        public static Link ReadLink(X509Certificate2 cert) {
            try { return ReadLinkHandle(cert.Handle); }
            finally { GC.KeepAlive(cert); }
        }
        private static Link ReadLinkHandle(IntPtr handle) {
            int size = 0;
            if (!CertGetCertificateContextProperty(handle, 2, IntPtr.Zero, ref size)) {
                if (Marshal.GetLastWin32Error() == unchecked((int)0x80092004)) return null; // CRYPT_E_NOT_FOUND
                throw new InvalidOperationException("pfx_provider_link");
            }
            if (size < Marshal.SizeOf(typeof(ProviderInfo)) || size > 16384) throw new InvalidOperationException("pfx_provider_link");
            IntPtr bytes = Marshal.AllocHGlobal(size);
            try {
                if (!CertGetCertificateContextProperty(handle, 2, bytes, ref size)) throw new InvalidOperationException("pfx_provider_link");
                var p = (ProviderInfo)Marshal.PtrToStructure(bytes, typeof(ProviderInfo));
                if (p.ParamsCount != 0) throw new InvalidOperationException("pfx_provider_link_parameters");
                return new Link { Container = p.Container, Provider = p.Provider, Type = p.Type, Flags = p.Flags, KeySpec = p.KeySpec };
            } finally { Marshal.FreeHGlobal(bytes); }
        }
        // A missing entry in My is not proof of disuse. Include custom machine
        // stores and service stores (including NTDS\My), even archived entries.
        // Do not let the runtime translate an enumeration error to an empty list.
        private delegate bool VisitStore(IntPtr name, uint flags, IntPtr info, IntPtr reserved, IntPtr arg);
        [DllImport("crypt32.dll", ExactSpelling = true)]
        private static extern bool CertEnumSystemStore(uint flags, IntPtr location, IntPtr arg, VisitStore visit);
        [DllImport("crypt32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CertOpenStore(IntPtr provider, uint enc, IntPtr crypt, uint flags, string name);
        [DllImport("crypt32.dll")]
        private static extern bool CertCloseStore(IntPtr store, uint flags);
        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern IntPtr CertEnumCertificatesInStore(IntPtr store, IntPtr previous);
        [DllImport("crypt32.dll")]
        private static extern bool CertFreeCertificateContext(IntPtr certificate);

        public static bool StoreLinks(IntPtr store, string name, string storeName) {
            IntPtr cert = IntPtr.Zero;
            try {
                for (;;) {
                    cert = CertEnumCertificatesInStore(store, cert);
                    if (cert == IntPtr.Zero) {
                        if (Marshal.GetLastWin32Error() != unchecked((int)0x80092004)) throw new InvalidOperationException("local_key_unreadable");
                        return false;
                    }
                    try {
                        var link = ReadLinkHandle(cert);
                        if (link == null) continue;
                        if (String.IsNullOrEmpty(link.Container)) throw new InvalidOperationException("local_key_unreadable");
                        if (String.Equals(name, link.Container, StringComparison.OrdinalIgnoreCase)) return true;
                    } catch (InvalidOperationException failure) {
                        // Keep the search inconclusive. Identify only the public
                        // certificate, never the provider's data or the key name.
                        using (var leaf = new X509Certificate2(cert))
                        using (var sha = SHA256.Create()) {
                            failure.Data["LinkStore"] = storeName;
                            failure.Data["LinkFingerprint"] = BitConverter.ToString(sha.ComputeHash(leaf.RawData)).Replace("-", "").ToLowerInvariant();
                        }
                        throw;
                    }
                }
            } finally { if (cert != IntPtr.Zero) CertFreeCertificateContext(cert); }
        }
        public static bool MachineLinks(string container) {
            const uint MachineLocation = 0x20000, Services = 0x50000, Existing = 0x4000, ReadOnly = 0x8000, Archived = 0x200;
            foreach (uint location in new uint[] { MachineLocation, Services }) {
                var names = new System.Collections.Generic.List<string>();
                if (!CertEnumSystemStore(location, IntPtr.Zero, IntPtr.Zero, delegate(IntPtr ptr, uint flags, IntPtr info, IntPtr reserved, IntPtr arg) {
                    names.Add(Marshal.PtrToStringUni(ptr));
                    return true;
                })) throw new InvalidOperationException("local_key_unreadable");
                if (location == MachineLocation && !names.Exists(n => String.Equals(n, "My", StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidOperationException("local_key_unreadable");
                foreach (string name in names) {
                    // Use only local names returned by this computer's enumerator.
                    if (String.IsNullOrEmpty(name) || name[0] == '\\' || name.Contains("/") ||
                        (location == MachineLocation ? name.Contains("\\") : name.Split('\\').Length != 2))
                        throw new InvalidOperationException("local_key_unreadable");
                    IntPtr store = CertOpenStore(new IntPtr(10), 0, IntPtr.Zero, location | Existing | ReadOnly | Archived, name);
                    if (store == IntPtr.Zero) throw new InvalidOperationException("local_key_unreadable");
                    try { if (StoreLinks(store, container, (location == MachineLocation ? @"LocalMachine\" : @"Services\") + name)) return true; }
                    finally { CertCloseStore(store, 0); }
                }
            }
            return false;
        }
        public static void ClearLink(X509Certificate2 cert) {
            if (!CertSetCertificateContextProperty(cert.Handle, 2, 0, IntPtr.Zero)) throw new InvalidOperationException("pfx_provider_link");
        }
        public static void WriteLink(X509Certificate2 cert, string container, string provider, uint type, uint flags, uint spec) {
            var p = new ProviderInfo { Container = container, Provider = provider, Type = type, Flags = flags, KeySpec = spec };
            IntPtr bytes = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(ProviderInfo)));
            try {
                Marshal.StructureToPtr(p, bytes, false);
                try {
                    if (!CertSetCertificateContextProperty(cert.Handle, 2, 0, bytes)) throw new InvalidOperationException("pfx_provider_link");
                } finally { Marshal.DestroyStructure(bytes, typeof(ProviderInfo)); }
            } finally { Marshal.FreeHGlobal(bytes); }
        }
        // Private user property on an intermediate added by this pending import.
        // ADD_NEW ensures it never replaces a copy another writer already added.
        private const uint DeliveryMarker = 0x8000;
        [StructLayout(LayoutKind.Sequential)] private struct Blob { public int Size; public IntPtr Data; }
        public static bool AddNew(X509Store store, X509Certificate2 cert, string marker) {
            if (marker != null) {
                byte[] data = System.Text.Encoding.ASCII.GetBytes(marker);
                GCHandle pinned = GCHandle.Alloc(data, GCHandleType.Pinned);
                try {
                    var blob = new Blob { Size = data.Length, Data = pinned.AddrOfPinnedObject() };
                    if (!SetBlob(cert.Handle, DeliveryMarker, 0, ref blob)) throw new InvalidOperationException("pfx_intermediate_marker");
                } finally { pinned.Free(); }
            }
            if (CertAddCertificateContextToStore(store.StoreHandle, cert.Handle, 1, IntPtr.Zero)) return true;
            if (Marshal.GetLastWin32Error() == unchecked((int)0x80092005)) return false; // CRYPT_E_EXISTS
            throw new InvalidOperationException("pfx_store_add");
        }
        public static bool HasMarker(X509Certificate2 cert, string marker) {
            int size = 0;
            if (!CertGetCertificateContextProperty(cert.Handle, DeliveryMarker, IntPtr.Zero, ref size)) {
                if (Marshal.GetLastWin32Error() == unchecked((int)0x80092004)) return false;
                throw new InvalidOperationException("pfx_intermediate_marker");
            }
            if (size != marker.Length) return false;
            var data = new byte[size];
            GCHandle pinned = GCHandle.Alloc(data, GCHandleType.Pinned);
            try {
                if (!CertGetCertificateContextProperty(cert.Handle, DeliveryMarker, pinned.AddrOfPinnedObject(), ref size)) throw new InvalidOperationException("pfx_intermediate_marker");
                return String.Equals(System.Text.Encoding.ASCII.GetString(data), marker, StringComparison.Ordinal);
            } finally { pinned.Free(); }
        }
        public static void Persist(X509Certificate2 ephemeral, string name, bool machine, byte[] dacl) {
            using (RSA rsa = ephemeral.GetRSAPrivateKey()) {
                if (rsa is RSACng) { Persist(((RSACng)rsa).Key, name, machine, dacl); return; }
                if (rsa != null) throw new InvalidOperationException("pfx_key_provider");
            }
            using (ECDsa ec = ephemeral.GetECDsaPrivateKey()) {
                if (!(ec is ECDsaCng)) throw new InvalidOperationException("pfx_key_provider");
                Persist(((ECDsaCng)ec).Key, name, machine, dacl);
            }
        }
        // Framework can import ephemeral keys allowing encrypted export but not
        // plaintext export. Transfer a password-protected PKCS#8 entirely in RAM.
        private static void Persist(CngKey ephemeral, string name, bool machine, byte[] dacl) {
            Transfer(ephemeral, name, delegate(IntPtr key) {
                Check(NCryptSetProperty(key, "Export Policy", new byte[4], 4, 0));
                if (machine) Check(NCryptSetProperty(key, "Security Descr", dacl, dacl.Length, 4)); // DACL_SECURITY_INFORMATION
                Check(NCryptFinalizeKey(key, Silent));
            }, machine ? Machine : 0);
        }
        // Without a name the copy exists only in memory.
        private static void Transfer(CngKey ephemeral, string name, Action<IntPtr> finish, uint scope) {
            var random = new byte[32];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(random);
            var password = new char[random.Length * 2 + 1];
            const string hex = "0123456789abcdef";
            for (int i = 0; i < random.Length; i++) {
                password[i * 2] = hex[random[i] >> 4]; password[i * 2 + 1] = hex[random[i] & 15];
            }
            Array.Clear(random, 0, random.Length);
            byte[] blob = null;
            IntPtr provider = IntPtr.Zero, key = IntPtr.Zero, text = IntPtr.Zero, buffers = IntPtr.Zero, oid = IntPtr.Zero, pbe = IntPtr.Zero;
            GCHandle secret = GCHandle.Alloc(password, GCHandleType.Pinned);
            try {
                const string transferOid = "1.2.840.113549.1.12.1.3"; // PBES1 3DES/SHA1 for local key transfer only
                oid = Marshal.StringToHGlobalAnsi(transferOid);
                pbe = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(PbeParams)));
                var parameters = new PbeParams { Iterations = 2048, SaltLength = 8, Salt = new byte[8] };
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(parameters.Salt);
                Marshal.StructureToPtr(parameters, pbe, false);
                int size = Marshal.SizeOf(typeof(Buffer));
                buffers = Marshal.AllocHGlobal(size * 3);
                Marshal.StructureToPtr(new Buffer { Size = password.Length * 2, Type = 46, Data = secret.AddrOfPinnedObject() }, buffers, false);
                Marshal.StructureToPtr(new Buffer { Size = transferOid.Length + 1, Type = 41, Data = oid }, IntPtr.Add(buffers, size), false);
                Marshal.StructureToPtr(new Buffer { Size = Marshal.SizeOf(typeof(PbeParams)), Type = 42, Data = pbe }, IntPtr.Add(buffers, size * 2), false);
                var desc = new BufferDesc { Count = 3, Buffers = buffers };
                int length;
                using (var ephemeralHandle = ephemeral.Handle) {
                    Check(NCryptExportKey(ephemeralHandle, IntPtr.Zero, "PKCS8_PRIVATEKEY", ref desc, null, 0, out length, Silent));
                    if (length <= 0 || length > 65536) throw new InvalidOperationException("pfx_named_key");
                    blob = new byte[length];
                    Check(NCryptExportKey(ephemeralHandle, IntPtr.Zero, "PKCS8_PRIVATEKEY", ref desc, blob, blob.Length, out length, Silent));
                }
                Check(NCryptOpenStorageProvider(out provider, Provider, 0));
                desc.Count = 1;
                if (name != null) {
                    text = Marshal.StringToHGlobalUni(name);
                    Marshal.StructureToPtr(new Buffer { Size = (name.Length + 1) * 2, Type = 45, Data = text }, IntPtr.Add(buffers, size), false);
                    desc.Count = 2;
                }
                Check(NCryptImportKey(provider, IntPtr.Zero, "PKCS8_PRIVATEKEY", ref desc, out key, blob, length, NoFinalize | Silent | scope));
                finish(key);
            } finally {
                if (blob != null) Array.Clear(blob, 0, blob.Length);
                Array.Clear(password, 0, password.Length);
                secret.Free();
                if (key != IntPtr.Zero) NCryptFreeObject(key);
                if (provider != IntPtr.Zero) NCryptFreeObject(provider);
                if (pbe != IntPtr.Zero) Marshal.FreeHGlobal(pbe);
                if (oid != IntPtr.Zero) Marshal.FreeHGlobal(oid);
                if (buffers != IntPtr.Zero) Marshal.FreeHGlobal(buffers);
                if (text != IntPtr.Zero) Marshal.FreeHGlobal(text);
            }
        }
        // SQL Server does not accept a key in a key storage provider. This stores the RSA key in the classic SChannel provider as
        // AT_KEYEXCHANGE, without export permission.
        public const string LegacyProvider = "Microsoft RSA SChannel Cryptographic Provider";
        public const uint LegacyType = 12, LegacySpec = 1;
        private const uint NewKeySet = 0x8, DeleteKeySet = 0x10;
        public static void PersistLegacy(X509Certificate2 ephemeral, string name, bool machine, byte[] dacl) {
            byte[] blob = null;
            IntPtr provider = IntPtr.Zero, key = IntPtr.Zero;
            try {
                using (RSA rsa = ephemeral.GetRSAPrivateKey()) {
                    if (rsa == null) throw new InvalidOperationException("pfx_key_provider");
                    if (!(rsa is RSACng)) throw new InvalidOperationException("pfx_key_provider");
                    blob = ExportLegacy(((RSACng)rsa).Key);
                }
                // BLOBHEADER.aiKeyAlg: CALG_RSA_KEYX makes the import an exchange key.
                if (blob.Length < 8 || BitConverter.ToUInt32(blob, 4) != 0xa400) throw new InvalidOperationException("pfx_named_key");
                uint scope = Silent | (machine ? Machine : 0);
                if (!CryptAcquireContext(out provider, name, LegacyProvider, LegacyType, NewKeySet | scope)) throw new InvalidOperationException("pfx_named_key");
                // The permissions are in place before the key is.
                if (dacl != null && !CryptSetProvParam(provider, 8, dacl, 4)) throw new InvalidOperationException("pfx_named_key");
                if (!CryptImportKey(provider, blob, blob.Length, IntPtr.Zero, 0, out key)) throw new InvalidOperationException("pfx_named_key");
            } finally {
                if (blob != null) Array.Clear(blob, 0, blob.Length);
                if (key != IntPtr.Zero) CryptDestroyKey(key);
                if (provider != IntPtr.Zero) CryptReleaseContext(provider, 0);
            }
        }
        // False: there was no such container.
        public static bool DeleteLegacy(string name, bool machine) {
            IntPtr none;
            if (CryptAcquireContext(out none, name, LegacyProvider, LegacyType, DeleteKeySet | Silent | (machine ? Machine : 0))) return true;
            if (Marshal.GetLastWin32Error() == unchecked((int)0x80090016)) return false; // NTE_BAD_KEYSET
            throw new InvalidOperationException("pfx_named_key");
        }
        private static byte[] ExportLegacy(CngKey ephemeral) {
            byte[] legacy = null;
            Transfer(ephemeral, null, delegate(IntPtr key) {
                Check(NCryptSetProperty(key, "Export Policy", new byte[] { 3, 0, 0, 0 }, 4, 0)); // this unnamed copy only
                Check(NCryptFinalizeKey(key, Silent));
                int size;
                Check(NCryptExportBlob(key, IntPtr.Zero, "CAPIPRIVATEBLOB", IntPtr.Zero, null, 0, out size, Silent));
                if (size <= 0 || size > 65536) throw new InvalidOperationException("pfx_named_key");
                legacy = new byte[size];
                Check(NCryptExportBlob(key, IntPtr.Zero, "CAPIPRIVATEBLOB", IntPtr.Zero, legacy, legacy.Length, out size, Silent));
            }, 0);
            return legacy;
        }
        [StructLayout(LayoutKind.Sequential)] private struct PbeParams {
            public int Iterations, SaltLength;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)] public byte[] Salt;
        }
        private static void Check(int result) {
            if (result != 0) throw new InvalidOperationException("pfx_named_key");
        }
        [DllImport("crypt32.dll", SetLastError = true)] private static extern bool CertGetCertificateContextProperty(IntPtr cert, uint id, IntPtr data, ref int size);
        [DllImport("crypt32.dll")] private static extern bool CertSetCertificateContextProperty(IntPtr cert, uint id, uint flags, IntPtr data);
        [DllImport("crypt32.dll", EntryPoint = "CertSetCertificateContextProperty")] private static extern bool SetBlob(IntPtr cert, uint id, uint flags, ref Blob data);
        [DllImport("crypt32.dll", SetLastError = true)] private static extern bool CertAddCertificateContextToStore(IntPtr store, IntPtr cert, uint how, IntPtr result);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] private static extern int NCryptOpenStorageProvider(out IntPtr provider, string name, uint flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] private static extern int NCryptExportKey(SafeHandle key, IntPtr wrappingKey, string type, ref BufferDesc parameters, [Out] byte[] data, int length, out int result, uint flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] private static extern int NCryptImportKey(IntPtr provider, IntPtr wrappingKey, string type, ref BufferDesc parameters, out IntPtr key, byte[] data, int length, uint flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] private static extern int NCryptSetProperty(IntPtr key, string name, byte[] data, int size, uint flags);
        [DllImport("ncrypt.dll", EntryPoint = "NCryptExportKey", CharSet = CharSet.Unicode)] private static extern int NCryptExportBlob(IntPtr key, IntPtr wrappingKey, string type, IntPtr parameters, [Out] byte[] data, int length, out int result, uint flags);
        [DllImport("advapi32.dll", EntryPoint = "CryptAcquireContextW", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool CryptAcquireContext(out IntPtr provider, string container, string name, uint type, uint flags);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool CryptSetProvParam(IntPtr provider, uint param, byte[] data, uint flags);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool CryptImportKey(IntPtr provider, byte[] data, int length, IntPtr wrappingKey, uint flags, out IntPtr key);
        [DllImport("advapi32.dll")] private static extern bool CryptDestroyKey(IntPtr key);
        [DllImport("advapi32.dll")] private static extern bool CryptReleaseContext(IntPtr provider, uint flags);
        [DllImport("ncrypt.dll")] private static extern int NCryptFinalizeKey(IntPtr key, uint flags);
        [DllImport("ncrypt.dll")] private static extern int NCryptFreeObject(IntPtr handle);
    }

    // HttpClient invokes this on a thread with no PowerShell runspace. Never
    // make the default chain's trust decision the basis for accepting a peer.
    public sealed class TlsValidation {
        private readonly X509Certificate2 root;
        private readonly DateTime utc;
        private volatile string refusal;
        public string Refusal { get { return refusal; } }
        // Below zero when the certificate of the server lacks nothing but the time: the clock of this host
        // is behind by at least this much. One that has ended is more likely just that.
        public TimeSpan ClockOff { get; private set; }
        private int state; // 0: the server is not checked yet, 1: checked, 2: abandoned before the check
        // Gives this connection up. True when the server was not checked: nothing was sent then, and a check
        // that Windows still makes refuses the server, so nothing is sent later either.
        public bool Abandon() { return System.Threading.Interlocked.CompareExchange(ref state, 2, 0) != 1; }
        public TlsValidation(X509Certificate2 root, DateTime utc) { this.root = root; this.utc = utc; }
        public Func<HttpRequestMessage, X509Certificate2, X509Chain, SslPolicyErrors, bool> Callback {
            get { return ValidateServer; }
        }
        private bool ValidateServer(HttpRequestMessage request, X509Certificate2 leaf, X509Chain offered, SslPolicyErrors errors) {
            if (System.Threading.Interlocked.CompareExchange(ref state, 1, 0) == 2) return false;
            try {
                if (leaf == null || (errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0) refusal = "tls_certificate_missing";
                else if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0 || leaf.Extensions["2.5.29.17"] == null) refusal = "tls_certificate_name";
                else refusal = CheckLeaf(leaf, root, utc, "1.3.6.1.5.5.7.3.1", false, offered);
                if (refusal == "tls_certificate_validity") {
                    var off = CheckClock(leaf, root, utc, "1.3.6.1.5.5.7.3.1", false, offered);
                    if (off < TimeSpan.Zero) ClockOff = off;
                }
            } catch { refusal = "tls_certificate_root"; }
            return refusal == null;
        }

        public static bool ValidateLeaf(X509Certificate2 leaf, X509Certificate2 root, DateTime utc, string usage, bool onlyUsage) {
            return CheckLeaf(leaf, root, utc, usage, onlyUsage, null) == null;
        }
        // How far the clock of this host is off at least when a certificate of this root is right in everything
        // but the time, below zero when it is behind. Zero for a valid certificate and for any other fault.
        public static TimeSpan LeafClockOff(X509Certificate2 leaf, X509Certificate2 root, DateTime utc, string usage, bool onlyUsage) {
            return CheckClock(leaf, root, utc, usage, onlyUsage, null);
        }
        private static TimeSpan CheckClock(X509Certificate2 leaf, X509Certificate2 root, DateTime utc, string usage, bool onlyUsage, X509Chain offered) {
            DateTime from = leaf.NotBefore.ToUniversalTime(), until = leaf.NotAfter.ToUniversalTime();
            if (root.NotBefore.ToUniversalTime() > from) from = root.NotBefore.ToUniversalTime();
            if (root.NotAfter.ToUniversalTime() < until) until = root.NotAfter.ToUniversalTime();
            if (utc >= from && utc < until) return TimeSpan.Zero;
            DateTime valid = utc < from ? from : until.AddSeconds(-1);
            return CheckLeaf(leaf, root, valid, usage, onlyUsage, offered) == null ? utc - valid : TimeSpan.Zero;
        }
        private static string CheckLeaf(X509Certificate2 leaf, X509Certificate2 root, DateTime utc, string usage, bool onlyUsage, X509Chain offered) {
            if (utc < leaf.NotBefore.ToUniversalTime() || utc >= leaf.NotAfter.ToUniversalTime() ||
                utc < root.NotBefore.ToUniversalTime() || utc >= root.NotAfter.ToUniversalTime()) return "tls_certificate_validity";
            if (String.Equals(leaf.Thumbprint, root.Thumbprint, StringComparison.Ordinal)) return "tls_certificate_root";
            bool hasUsage = false;
            foreach (X509Extension ext in leaf.Extensions) {
                if (ext.Oid.Value == "2.5.29.19" && new X509BasicConstraintsExtension(ext, ext.Critical).CertificateAuthority) return "tls_certificate_usage";
                if (ext.Oid.Value != "2.5.29.37") continue;
                var eku = new X509EnhancedKeyUsageExtension(ext, ext.Critical).EnhancedKeyUsages;
                if (onlyUsage && eku.Count != 1) return "tls_certificate_usage";
                foreach (var oid in eku) if (oid.Value == usage) hasUsage = true;
            }
            if (!hasUsage) return "tls_certificate_usage";
            // Windows exclusive trust mode ignores the system Root and TrustedPeople
            // stores. A memory store holds exactly the out-of-band root. No AIA or
            // root updates during this validation. V1 issues directly from its root.
            var store = CertOpenStore(new IntPtr(2), 0, IntPtr.Zero, 0, IntPtr.Zero); // CERT_STORE_PROV_MEMORY
            if (store == IntPtr.Zero) return "tls_certificate_root";
            IntPtr engine = IntPtr.Zero, chain = IntPtr.Zero, extra = IntPtr.Zero;
            IntPtr oidString = IntPtr.Zero, usageArray = IntPtr.Zero;
            try {
                if (!CertAddCertificateContextToStore(store, root.Handle, 1, IntPtr.Zero)) return "tls_certificate_root";
                var config = new EngineConfig { Size = (uint)Marshal.SizeOf(typeof(EngineConfig)), ExclusiveRoot = store };
                if (!CertCreateCertificateChainEngine(ref config, out engine)) return "tls_certificate_root";
                extra = CertOpenStore(new IntPtr(2), 0, IntPtr.Zero, 0, IntPtr.Zero);
                if (extra == IntPtr.Zero) return "tls_certificate_root";
                if (offered != null) {
                    foreach (X509ChainElement element in offered.ChainElements) {
                        // Issuer candidates only; the exclusive root store is separate.
                        if (!CertAddCertificateContextToStore(extra, element.Certificate.Handle, 4, IntPtr.Zero)) return "tls_certificate_root";
                    }
                }
                oidString = Marshal.StringToHGlobalAnsi(usage);
                usageArray = Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.WriteIntPtr(usageArray, oidString);
                var policy = new ChainPara { Size = (uint)Marshal.SizeOf(typeof(ChainPara)), Usage = new UsageMatch { Usage = new Usage { Count = 1, Oids = usageArray } } };
                long fileTime = utc.ToFileTimeUtc();
                const uint offline = 0x4 | 0x100 | 0x2000 | 0x10000; // cache only, no root updates, no AIA, weak-signature checks
                if (!CertGetCertificateChain(engine, leaf.Handle, ref fileTime, extra, ref policy, offline, IntPtr.Zero, out chain)) return "tls_certificate_root";
                int status = Marshal.ReadInt32(chain, 4);
                if ((status & 0x1) != 0) return "tls_certificate_validity";
                if ((status & 0x10) != 0) return "tls_certificate_usage";
                if ((status & 0xf800) != 0) return "tls_certificate_name"; // name constraints
                if (status != 0 || Marshal.ReadInt32(chain, 12) != 1) return "tls_certificate_root";
                var simple = Marshal.ReadIntPtr(Marshal.ReadIntPtr(chain, 16));
                return Marshal.ReadInt32(simple, 12) == 2 ? null : "tls_certificate_root"; // leaf and exclusive trust anchor only
            } finally {
                if (chain != IntPtr.Zero) CertFreeCertificateChain(chain);
                if (engine != IntPtr.Zero) CertFreeCertificateChainEngine(engine);
                if (extra != IntPtr.Zero) CertCloseStore(extra, 0);
                if (usageArray != IntPtr.Zero) Marshal.FreeHGlobal(usageArray);
                if (oidString != IntPtr.Zero) Marshal.FreeHGlobal(oidString);
                CertCloseStore(store, 0);
            }
        }

        [StructLayout(LayoutKind.Sequential)] private struct EngineConfig {
            public uint Size;
            public IntPtr RestrictedRoot, RestrictedTrust, RestrictedOther;
            public uint AdditionalCount;
            public IntPtr Additional;
            public uint Flags, UrlTimeout, CacheSize, Cycle;
            public IntPtr ExclusiveRoot, ExclusivePeople;
            public uint ExclusiveFlags;
        }
        [StructLayout(LayoutKind.Sequential)] private struct Usage { public uint Count; public IntPtr Oids; }
        [StructLayout(LayoutKind.Sequential)] private struct UsageMatch { public uint Type; public Usage Usage; }
        [StructLayout(LayoutKind.Sequential)] private struct ChainPara {
            public uint Size;
            public UsageMatch Usage, Issuance;
            public uint UrlTimeout;
            [MarshalAs(UnmanagedType.Bool)] public bool CheckFreshness;
            public uint Freshness;
            public IntPtr CacheResync, StrongSign;
            public uint StrongSignFlags;
        }
        // .NET Framework does not expose ExportSubjectPublicKeyInfo. These
        // Windows library calls encode the public key only, not key bytes or ASN.1 by hand.
        public static byte[] ExportSpki(System.Runtime.InteropServices.SafeHandle key) {
            int size = 0;
            if (!CryptExportPublicKeyInfo(key, 0, 1, IntPtr.Zero, ref size) || size <= 0 || size > 8192) throw new InvalidOperationException("spki_export");
            var info = Marshal.AllocHGlobal(size);
            try {
                if (!CryptExportPublicKeyInfo(key, 0, 1, info, ref size)) throw new InvalidOperationException("spki_export");
                size = 0;
                var format = new IntPtr(8); // X509_PUBLIC_KEY_INFO
                if (!CryptEncodeObjectEx(1, format, info, 0, IntPtr.Zero, null, ref size) || size <= 0 || size > 8192) throw new InvalidOperationException("spki_encode");
                var der = new byte[size];
                if (!CryptEncodeObjectEx(1, format, info, 0, IntPtr.Zero, der, ref size) || size != der.Length) throw new InvalidOperationException("spki_encode");
                return der;
            } finally { Marshal.FreeHGlobal(info); }
        }
        [DllImport("crypt32.dll")] private static extern bool CryptExportPublicKeyInfo(SafeHandle key, uint spec, uint encoding, IntPtr info, ref int size);
        [DllImport("crypt32.dll")] private static extern bool CryptEncodeObjectEx(uint encoding, IntPtr format, IntPtr input, uint flags, IntPtr parameters, [Out] byte[] data, ref int size);
        [DllImport("crypt32.dll")] private static extern IntPtr CertOpenStore(IntPtr provider, uint enc, IntPtr crypt, uint flags, IntPtr args);
        [DllImport("crypt32.dll")] private static extern bool CertCloseStore(IntPtr store, uint flags);
        [DllImport("crypt32.dll")] private static extern bool CertAddCertificateContextToStore(IntPtr store, IntPtr cert, uint how, IntPtr result);
        [DllImport("crypt32.dll")] private static extern bool CertCreateCertificateChainEngine(ref EngineConfig config, out IntPtr engine);
        [DllImport("crypt32.dll")] private static extern void CertFreeCertificateChainEngine(IntPtr engine);
        [DllImport("crypt32.dll")] private static extern bool CertGetCertificateChain(IntPtr engine, IntPtr cert, ref long time, IntPtr store, ref ChainPara policy, uint flags, IntPtr reserved, out IntPtr chain);
        [DllImport("crypt32.dll")] private static extern void CertFreeCertificateChain(IntPtr chain);
    }
}
