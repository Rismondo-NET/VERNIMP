package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const testVersion = "1.2.3"

func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func writeTestFile(t *testing.T, d, name string, b []byte) {
	t.Helper()
	p := filepath.Join(d, filepath.FromSlash(name))
	require(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require(t, os.WriteFile(p, b, 0o644))
}

// An ELF container for verification tests only, with no executable code.
func elfFixture(machine elf.Machine) []byte {
	b := make([]byte, 64+56)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	e := binary.LittleEndian
	e.PutUint16(b[16:], uint16(elf.ET_EXEC))
	e.PutUint16(b[18:], uint16(machine))
	e.PutUint32(b[20:], 1)
	e.PutUint64(b[24:], 0x400000)
	e.PutUint64(b[32:], 64)
	e.PutUint16(b[52:], 64)
	e.PutUint16(b[54:], 56)
	e.PutUint16(b[56:], 1)
	e.PutUint32(b[64:], uint32(elf.PT_LOAD))
	return b
}

func testRelease(t *testing.T, arch string) (string, manifest) {
	t.Helper()
	d := t.TempDir()
	m := manifest{Version: testVersion, Commit: strings.Repeat("a", 40), OS: "linux", Arch: arch, Files: map[string]string{}}
	for _, name := range append(append([]string{}, required...), updateRequired...) {
		data := []byte("fixture\n")
		switch name {
		case "VERSION":
			data = []byte(testVersion + "\n")
		case "vernimp-installer", "vernimp-updater", "vernimpd":
			machine := elf.EM_X86_64
			if arch == "arm64" {
				machine = elf.EM_AARCH64
			}
			data = elfFixture(machine)
		default:
			if strings.HasPrefix(name, "deploy/") && name != "deploy/install.sh" {
				var err error
				data, err = os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
				require(t, err)
			}
		}
		writeTestFile(t, d, name, data)
		m.Files[name] = digest(data)
	}
	writeTestFile(t, d, manifestName, jsonFile(m))
	return d, m
}

func TestReleaseAcceptsTheExternalBackupHook(t *testing.T) {
	t.Parallel()
	dir, manifest := testRelease(t, "amd64")
	const asset = "deploy/backup-hook.sh"
	data, err := os.ReadFile(filepath.Join("..", "..", asset))
	require(t, err)
	writeTestFile(t, dir, asset, data)
	manifest.Files[asset] = digest(data)
	writeTestFile(t, dir, manifestName, jsonFile(manifest))
	bundle, err := VerifyRelease(dir, "amd64")
	require(t, err)
	require(t, bundle.Close())
}

func testDirectoryLink(t *testing.T, link, target string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		// Windows junctions, unlike symlinks, do not need elevated privileges.
		// cmd.exe reads a forward slash as a switch, so a TEMP written as C:/... must be cleaned first.
		link, target = filepath.Clean(link), filepath.Clean(target)
		if b, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("create test junction: %v: %s", err, b)
		}
		return
	}
	require(t, os.Symlink(target, link))
}

func TestReleaseRejectsChangedExtraLinkedUnsafeAndWrongArchitecture(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		alter      func(*testing.T, string, manifest)
	}{
		{"changed", "SHA-256", func(t *testing.T, d string, _ manifest) {
			writeTestFile(t, d, "web/static/index.html", []byte("changed"))
		}},
		{"extra", "unexpected release file", func(t *testing.T, d string, _ manifest) { writeTestFile(t, d, "extra", nil) }},
		{"empty-directory", "unexpected release directory", func(t *testing.T, d string, _ manifest) { require(t, os.Mkdir(filepath.Join(d, "extra"), 0o755)) }},
		{"hardlink", "has links", func(t *testing.T, d string, _ manifest) {
			require(t, os.Link(filepath.Join(d, "vernimpd"), filepath.Join(t.TempDir(), "outside")))
		}},
		{"directory-link", "not a regular file", func(t *testing.T, d string, _ manifest) { testDirectoryLink(t, filepath.Join(d, "extra"), t.TempDir()) }},
		{"traversal", "invalid release file path", func(t *testing.T, d string, m manifest) {
			m.Files["web/static/../../../out"] = strings.Repeat("a", 64)
			writeTestFile(t, d, manifestName, jsonFile(m))
		}},
		{"case collision", "differ only by case", func(t *testing.T, d string, m manifest) {
			m.Files["web/static/INDEX.html"] = strings.Repeat("a", 64)
			writeTestFile(t, d, manifestName, jsonFile(m))
		}},
		{"missing", "are missing", func(t *testing.T, d string, _ manifest) { require(t, os.Remove(filepath.Join(d, "vernimpd"))) }},
		{"manifest architecture", "must target linux/amd64", func(t *testing.T, d string, m manifest) {
			m.Arch = "arm64"
			writeTestFile(t, d, manifestName, jsonFile(m))
		}},
		{"ELF architecture", "not a static linux/amd64", func(t *testing.T, d string, m manifest) {
			b := elfFixture(elf.EM_AARCH64)
			m.Files["vernimpd"] = digest(b)
			writeTestFile(t, d, "vernimpd", b)
			writeTestFile(t, d, manifestName, jsonFile(m))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, m := testRelease(t, "amd64")
			tc.alter(t, d, m)
			b, err := VerifyRelease(d, "amd64")
			if b != nil {
				_ = b.Close()
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestRehashesReleaseBeforeCopy(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	b, err := VerifyRelease(d, "amd64")
	require(t, err)
	defer b.Close()
	writeTestFile(t, d, "vernimpd", []byte("replaced after verification"))
	if _, err := b.read("vernimpd"); err == nil {
		t.Fatal("changed bytes were accepted")
	}
}

func TestArchivePortableModesAndRoundTrip(t *testing.T) {
	t.Parallel()
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			d, m := testRelease(t, arch)
			b, err := VerifyRelease(d, arch)
			require(t, err)
			defer b.Close()
			var a, second bytes.Buffer
			require(t, b.Archive(&a))
			require(t, b.Archive(&second))
			if !bytes.Equal(a.Bytes(), second.Bytes()) {
				t.Fatal("archive changed on repeat")
			}
			z, err := gzip.NewReader(&a)
			require(t, err)
			defer z.Close()
			r := tar.NewReader(z)
			seen := map[string]bool{}
			dirs := map[string]bool{".": true}
			dst := t.TempDir()
			for {
				h, err := r.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				require(t, err)
				name := strings.TrimSuffix(h.Name, "/")
				if !dirs[path.Dir(name)] {
					t.Fatalf("parent must precede entry: %s", h.Name)
				}
				if h.Typeflag == tar.TypeDir {
					if h.Mode != 0o755 || dirs[name] {
						t.Fatalf("unexpected directory header: %#v", h)
					}
					dirs[name] = true
					require(t, os.Mkdir(filepath.Join(dst, filepath.FromSlash(name)), 0o755))
					continue
				}
				rel, inRoot := strings.CutPrefix(h.Name, archiveRoot+"/")
				if !inRoot || seen[h.Name] || h.Typeflag != tar.TypeReg || h.Mode != int64(executable(rel)) {
					t.Fatalf("unexpected archive header: %#v", h)
				}
				seen[h.Name] = true
				data, err := io.ReadAll(r)
				require(t, err)
				writeTestFile(t, dst, h.Name, data)
			}
			if len(seen) != len(m.Files)+1 {
				t.Fatal(seen)
			}
			b2, err := VerifyRelease(filepath.Join(dst, archiveRoot), arch)
			require(t, err)
			defer b2.Close()
			if b.Digest() != b2.Digest() {
				t.Fatal("archive manifest changed")
			}
		})
	}
}

func TestNoSiteDefaults(t *testing.T) {
	t.Parallel()
	// Go imports and the existing documentation URL must use the canonical
	// repository namespace. Strip just that literal, not other substrings.
	namespace := "github.com/" + "Rism" + "ondo-NET/VERNIMP"
	bad := []string{"rism" + "ondo", "192." + "168.", "at" + "vie"}
	for _, name := range []string{"cmd/vernimp-installer", "internal/installer", "deploy"} {
		root := filepath.Join("..", "..", filepath.FromSlash(name))
		require(t, fs.WalkDir(os.DirFS(root), ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
			if err != nil {
				return err
			}
			s := strings.ToLower(strings.ReplaceAll(string(b), namespace, ""))
			for _, needle := range bad {
				if strings.Contains(s, needle) {
					t.Errorf("%s/%s contains forbidden site material", name, p)
				}
			}
			return nil
		}))
	}
}

func TestAnswersRejectSecretAndPublicListen(t *testing.T) {
	t.Parallel()
	var a Answers
	if err := decode([]byte(`{"password":"do-not-echo"}`), &a); err == nil {
		t.Fatal("unknown answers key accepted")
	}
	for _, listen := range []string{"0.0.0.0:8443", "127.0.0.1:0", "[::]:8443", "203.0.113.23:8443", "host.example:8443"} {
		a = defaults()
		a.Listen = listen
		if a.validate() == nil {
			t.Error("accepted", listen)
		}
	}
	b := jsonFile(defaults())
	if !json.Valid(b) {
		t.Fatal("defaults not representable in JSON")
	}
}

func readFileForTest(name string) ([]byte, error) { return os.ReadFile(name) }
