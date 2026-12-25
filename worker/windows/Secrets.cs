using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace Vernimp.Windows {
    // A PFX password, artifact token, enrolment code or receipt. PowerShell sees
    // only this object: its ToString() and its public members reveal nothing, so
    // a parameter binding, ConvertTo-Json or Format-List cannot log the value.
    // The text lives in a char[] that Dispose() clears. Nothing here is a string
    // except the one System.String the .NET PFX import API itself requires (see ImportPfx).
    public sealed class Secret : IDisposable {
        private char[] text;
        private Secret(char[] text) { this.text = text; }

        public bool IsEmpty { get { return text != null && text.Length == 0; } }
        public override string ToString() { return "Vernimp.Windows.Secret"; }

        // The canonical unpadded Base64URL form of 32 random bytes.
        private static bool Valid(char[] candidate) {
            if (candidate.Length != 43) return false;
            for (int i = 0; i < 42; i++) {
                char c = candidate[i];
                bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
                if (!ok) return false;
            }
            return "AEIMQUYcgkosw048".IndexOf(candidate[42]) >= 0;
        }
        // Decoder entry. The caller keeps no copy of the characters.
        internal static Secret FromChars(char[] candidate, bool allowEmpty) {
            if (candidate.Length == 0 && allowEmpty) return new Secret(new char[0]);
            if (!Valid(candidate)) { Array.Clear(candidate, 0, candidate.Length); throw new InvalidOperationException("protocol_value"); }
            return new Secret(candidate);
        }
        public static Secret None() { return new Secret(new char[0]); }
        // A second holder for the same text, for a caller that must use a secret twice.
        public Secret Copy() { return new Secret((char[])Chars.Clone()); }
        public static Secret Generate() {
            var bytes = new byte[32];
            try {
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
                var chars = new char[43];
                const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
                int n = 0, acc = 0, bits = 0;
                foreach (byte b in bytes) {
                    acc = (acc << 8) | b; bits += 8;
                    while (bits >= 6) { bits -= 6; chars[n++] = alphabet[(acc >> bits) & 63]; }
                    acc &= (1 << bits) - 1;
                }
                if (bits > 0) chars[n++] = alphabet[(acc << (6 - bits)) & 63];
                return FromChars(chars, false);
            } finally { Array.Clear(bytes, 0, bytes.Length); }
        }
        // For tests and fixtures that already hold the text. Production code never calls it.
        public static Secret Parse(string value) { return FromChars(value.ToCharArray(), false); }
        // The installer reads the enrolment code as a SecureString and never as a string.
        public static Secret FromSecureString(SecureString secure) {
            IntPtr bstr = IntPtr.Zero;
            char[] chars = null;
            try {
                bstr = Marshal.SecureStringToBSTR(secure);
                chars = new char[secure.Length];
                Marshal.Copy(bstr, chars, 0, chars.Length);
                var result = FromChars(chars, false);
                chars = null;
                return result;
            } finally {
                if (bstr != IntPtr.Zero) Marshal.ZeroFreeBSTR(bstr);
                if (chars != null) Array.Clear(chars, 0, chars.Length);
            }
        }
        // The one place the password becomes a string: the Framework import call takes nothing else.
        // That System.String cannot be cleared; it lives until the garbage collector reclaims it.
        public X509Certificate2Collection ImportPfx(byte[] pfx, X509KeyStorageFlags flags) {
            if (text == null || text.Length == 0) throw new ObjectDisposedException("Secret");
            var certs = new X509Certificate2Collection();
            // Called by reflection: newer runtimes mark Import obsolete and fail the compile on it,
            // while the worker itself runs on Framework, where it is the supported call.
            var import = typeof(X509Certificate2Collection).GetMethod("Import", new Type[] { typeof(byte[]), typeof(string), typeof(X509KeyStorageFlags) });
            try { import.Invoke(certs, new object[] { pfx, new string(text), flags }); return certs; }
            catch (System.Reflection.TargetInvocationException failure) {
                foreach (X509Certificate2 cert in certs) cert.Dispose();
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure.InnerException).Throw();
                throw;
            }
        }
        internal char[] Chars { get { if (text == null) throw new ObjectDisposedException("Secret"); return text; } }
        public void Dispose() {
            if (text != null) { Array.Clear(text, 0, text.Length); text = null; }
        }
    }

    // The strict v1 JSON reader and a small writer. They are the only code that
    // turns wire bytes into values, so secret members never become strings.
    public static class WireJson {
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        // Members whose string value is a secret. A receipt may be empty.
        private static bool IsSecretName(string name, out bool allowEmpty) {
            allowEmpty = false;
            if (name == "password" || name == "artifact_token") return true;
            if (name == "receipt") { allowEmpty = true; return true; }
            return false;
        }

        private sealed class Reader {
            public char[] Text; public int At, End;
            // Every holder created so far. A failed parse drops the partial result, which may not
            // even be attached to its parent yet, so the holders are disposed from here.
            public List<Secret> Secrets;
        }

        public static OrderedDictionary Parse(byte[] utf8) { return Parse(utf8, new List<Secret>()); }

        // made receives every holder the parse creates; all are disposed if the parse fails.
        public static OrderedDictionary Parse(byte[] utf8, List<Secret> made) {
            char[] chars;
            try { chars = Utf8.GetChars(utf8); }
            catch (ArgumentException) { throw new InvalidOperationException("protocol_json"); }
            bool complete = false;
            try {
                var reader = new Reader { Text = chars, At = 0, End = chars.Length, Secrets = made };
                SkipSpace(reader);
                if (reader.At >= reader.End || chars[reader.At] != '{') throw new InvalidOperationException("protocol_json");
                var value = ReadObject(reader, 0);
                SkipSpace(reader);
                if (reader.At != reader.End) throw new InvalidOperationException("protocol_json");
                complete = true;
                return value;
            } finally {
                Array.Clear(chars, 0, chars.Length);
                if (!complete) foreach (Secret holder in made) holder.Dispose();
            }
        }

        private static void SkipSpace(Reader r) {
            while (r.At < r.End) {
                char c = r.Text[r.At];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') r.At++; else break;
            }
        }
        private static char Peek(Reader r) {
            SkipSpace(r);
            if (r.At >= r.End) throw new InvalidOperationException("protocol_json");
            return r.Text[r.At];
        }
        private static OrderedDictionary ReadObject(Reader r, int depth) {
            if (depth > 12) throw new InvalidOperationException("protocol_json");
            r.At++; // {
            var obj = new OrderedDictionary(StringComparer.Ordinal);
            if (Peek(r) == '}') { r.At++; return obj; }
            while (true) {
                if (Peek(r) != '"') throw new InvalidOperationException("protocol_json");
                int start = r.At;
                int end = StringEnd(r);
                // Member names are ASCII lower case and never escaped. The
                // only dotted field is the named SSTP ownership choice.
                var nameChars = new char[end - start - 2];
                Array.Copy(r.Text, start + 1, nameChars, 0, nameChars.Length);
                string name = new string(nameChars);
                if (name != "sha256" && name != "option.sstp_owner" && name != "option.replaces" && !Regex.IsMatch(name, @"\A[a-z_]+\z", RegexOptions.CultureInvariant)) throw new InvalidOperationException("protocol_field");
                r.At = end;
                if (obj.Contains(name)) throw new InvalidOperationException("protocol_field");
                if (Peek(r) != ':') throw new InvalidOperationException("protocol_field");
                r.At++;
                bool allowEmpty;
                obj.Add(name, ReadValue(r, depth + 1, IsSecretName(name, out allowEmpty), allowEmpty));
                char next = Peek(r);
                r.At++;
                if (next == '}') break;
                if (next != ',') throw new InvalidOperationException("protocol_json");
            }
            return obj;
        }
        // Index just after the closing quote of the string that starts at r.At.
        private static int StringEnd(Reader r) {
            int i = r.At + 1;
            while (i < r.End) {
                char c = r.Text[i];
                if (c == '"') return i + 1;
                if (c < 0x20) throw new InvalidOperationException("protocol_json");
                if (c == '\\') {
                    if (i + 1 >= r.End) throw new InvalidOperationException("protocol_json");
                    char e = r.Text[i + 1];
                    if (e == 'u') {
                        if (i + 5 >= r.End) throw new InvalidOperationException("protocol_json");
                        for (int k = i + 2; k < i + 6; k++) if (!Uri.IsHexDigit(r.Text[k])) throw new InvalidOperationException("protocol_json");
                        i += 6;
                    } else if ("\"\\/bfnrt".IndexOf(e) >= 0) i += 2;
                    else throw new InvalidOperationException("protocol_json");
                } else i++;
            }
            throw new InvalidOperationException("protocol_json");
        }
        private static int Hex4(char[] text, int at) {
            // StringEnd has already checked that these are hex digits. No string is built, because
            // an escaped character of a secret must not become one.
            int value = 0;
            for (int k = 0; k < 4; k++) {
                char c = text[at + k];
                int digit = c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;
                value = value * 16 + digit;
            }
            return value;
        }
        // Counts the characters of the string between its quotes and, when output is given, writes
        // them. The same pass validates, so a secret is only ever copied into an exactly sized array.
        // A surrogate escape must be half of a pair: a lone one is refused.
        private static int Unescape(Reader r, int start, int end, char[] output) {
            int count = 0;
            for (int i = start + 1; i < end - 1; i++) {
                char c = r.Text[i];
                if (c != '\\') { if (output != null) output[count] = c; count++; continue; }
                char e = r.Text[++i];
                char produced;
                switch (e) {
                    case 'b': produced = '\b'; break;
                    case 'f': produced = '\f'; break;
                    case 'n': produced = '\n'; break;
                    case 'r': produced = '\r'; break;
                    case 't': produced = '\t'; break;
                    case 'u':
                        int unit = Hex4(r.Text, i + 1);
                        i += 4;
                        if (unit >= 0xDC00 && unit <= 0xDFFF) throw new InvalidOperationException("protocol_json");
                        if (unit >= 0xD800 && unit <= 0xDBFF) {
                            // The low half must follow at once: a second six-character escape that ends before the closing quote at end - 1.
                            if (i + 6 > end - 2 || r.Text[i + 1] != '\\' || r.Text[i + 2] != 'u') throw new InvalidOperationException("protocol_json");
                            int low = Hex4(r.Text, i + 3);
                            if (low < 0xDC00 || low > 0xDFFF) throw new InvalidOperationException("protocol_json");
                            if (output != null) { output[count] = (char)unit; output[count + 1] = (char)low; }
                            count += 2;
                            i += 6;
                            continue;
                        }
                        produced = (char)unit; break;
                    default: produced = e; break;
                }
                if (output != null) output[count] = produced;
                count++;
            }
            return count;
        }
        private static char[] Unescape(Reader r, int start, int end) {
            var output = new char[Unescape(r, start, end, null)];
            try { Unescape(r, start, end, output); return output; }
            catch { Array.Clear(output, 0, output.Length); throw; }
        }
        private static object ReadValue(Reader r, int depth, bool secret, bool allowEmpty) {
            if (depth > 12) throw new InvalidOperationException("protocol_json");
            char c = Peek(r);
            if (c == '{') return ReadObject(r, depth);
            if (c == '[') {
                r.At++;
                var list = new List<object>();
                if (Peek(r) == ']') { r.At++; return list.ToArray(); }
                while (true) {
                    if (list.Count >= 256) throw new InvalidOperationException("protocol_array");
                    list.Add(ReadValue(r, depth + 1, false, false));
                    char next = Peek(r);
                    r.At++;
                    if (next == ']') break;
                    if (next != ',') throw new InvalidOperationException("protocol_json");
                }
                return list.ToArray();
            }
            if (c == '"') {
                int start = r.At;
                int end = StringEnd(r);
                r.At = end;
                var chars = Unescape(r, start, end);
                if (secret) {
                    var holder = Secret.FromChars(chars, allowEmpty);
                    r.Secrets.Add(holder);
                    return holder;
                }
                return new string(chars);
            }
            if (c == '-' || (c >= '0' && c <= '9')) {
                int start = r.At;
                int i = start;
                if (r.Text[i] == '-') i++;
                if (i >= r.End) throw new InvalidOperationException("protocol_json");
                if (r.Text[i] == '0') i++;
                else if (r.Text[i] >= '1' && r.Text[i] <= '9') { while (i < r.End && r.Text[i] >= '0' && r.Text[i] <= '9') i++; }
                else throw new InvalidOperationException("protocol_json");
                if (i + 1 < r.End && r.Text[i] == '.' && r.Text[i + 1] >= '0' && r.Text[i + 1] <= '9') {
                    i++;
                    while (i < r.End && r.Text[i] >= '0' && r.Text[i] <= '9') i++;
                }
                if (i < r.End && (r.Text[i] == 'e' || r.Text[i] == 'E')) {
                    int j = i + 1;
                    if (j < r.End && (r.Text[j] == '+' || r.Text[j] == '-')) j++;
                    if (j < r.End && r.Text[j] >= '0' && r.Text[j] <= '9') {
                        while (j < r.End && r.Text[j] >= '0' && r.Text[j] <= '9') j++;
                        i = j;
                    }
                }
                r.At = i;
                long n;
                if (long.TryParse(new string(r.Text, start, i - start), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out n)) return n;
                throw new InvalidOperationException("protocol_number");
            }
            if (Literal(r, "true")) return true;
            if (Literal(r, "false")) return false;
            if (Literal(r, "null")) return null;
            throw new InvalidOperationException("protocol_json");
        }
        private static bool Literal(Reader r, string word) {
            if (r.At + word.Length > r.End) return false;
            for (int i = 0; i < word.Length; i++) if (r.Text[r.At + i] != word[i]) return false;
            r.At += word.Length;
            return true;
        }

        // Writes strings, secrets, integers, booleans, null, nested dictionaries
        // and object arrays. Secret text goes straight into the byte buffer.
        public static byte[] Encode(IDictionary body) {
            var sink = new Sink();
            try {
                WriteDictionary(sink, body, 0);
                return sink.ToArray();
            }
            // Whatever the caller hands in, the failure is a fixed code: a lone surrogate, a
            // disposed secret, a key that is not a string.
            catch (ArgumentException) { throw new InvalidOperationException("protocol_json"); }
            catch (ObjectDisposedException) { throw new InvalidOperationException("protocol_json"); }
            catch (InvalidCastException) { throw new InvalidOperationException("protocol_json"); }
            catch (OverflowException) { throw new InvalidOperationException("protocol_json"); }
            finally { sink.Clear(); }
        }
        private sealed class Sink {
            private byte[] buffer = new byte[256];
            private int used;
            public void Put(byte b) {
                if (used == buffer.Length) Grow();
                buffer[used++] = b;
            }
            private void Grow() {
                var larger = new byte[buffer.Length * 2];
                Buffer.BlockCopy(buffer, 0, larger, 0, used);
                Array.Clear(buffer, 0, buffer.Length);
                buffer = larger;
            }
            public void Put(string s) { foreach (byte b in Encoding.ASCII.GetBytes(s)) Put(b); }
            public void PutText(char[] chars, int offset, int count) {
                var bytes = Utf8.GetBytes(chars, offset, count);
                try { foreach (byte b in bytes) Put(b); } finally { Array.Clear(bytes, 0, bytes.Length); }
            }
            public byte[] ToArray() { var copy = new byte[used]; Buffer.BlockCopy(buffer, 0, copy, 0, used); return copy; }
            public void Clear() { Array.Clear(buffer, 0, buffer.Length); used = 0; }
        }
        private static void WriteString(Sink sink, char[] chars) {
            sink.Put((byte)'"');
            for (int i = 0; i < chars.Length; i++) {
                char c = chars[i];
                if (c == '"' || c == '\\') { sink.Put((byte)'\\'); sink.Put((byte)c); }
                else if (c < 0x20) sink.Put("\\u" + ((int)c).ToString("x4", CultureInfo.InvariantCulture));
                else if (c < 0x80) sink.Put((byte)c);
                else {
                    int j = i;
                    while (j < chars.Length && chars[j] >= 0x80) j++;
                    sink.PutText(chars, i, j - i);
                    i = j - 1;
                }
            }
            sink.Put((byte)'"');
        }
        private static void WriteValue(Sink sink, object value, int depth) {
            if (depth > 12) throw new InvalidOperationException("protocol_json");
            if (value == null) sink.Put("null");
            else if (value is Secret) WriteString(sink, ((Secret)value).Chars);
            else if (value is string) WriteString(sink, ((string)value).ToCharArray());
            else if (value is bool) sink.Put((bool)value ? "true" : "false");
            else if (value is int || value is long) sink.Put(Convert.ToInt64(value).ToString(CultureInfo.InvariantCulture));
            else if (value is IDictionary) WriteDictionary(sink, (IDictionary)value, depth + 1);
            else if (value is object[]) {
                sink.Put((byte)'[');
                bool first = true;
                foreach (object item in (object[])value) {
                    if (!first) sink.Put((byte)',');
                    first = false;
                    WriteValue(sink, item, depth + 1);
                }
                sink.Put((byte)']');
            } else throw new InvalidOperationException("protocol_json");
        }
        private static void WriteDictionary(Sink sink, IDictionary dictionary, int depth) {
            sink.Put((byte)'{');
            bool first = true;
            foreach (DictionaryEntry entry in dictionary) {
                if (!first) sink.Put((byte)',');
                first = false;
                var name = entry.Key as string;
                if (name == null) throw new InvalidOperationException("protocol_json");
                WriteString(sink, name.ToCharArray());
                sink.Put((byte)':');
                WriteValue(sink, entry.Value, depth);
            }
            sink.Put((byte)'}');
        }
    }
}
