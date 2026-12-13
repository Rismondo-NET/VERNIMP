// vernimp-release-sign is an owner-operated tool. Release CI calls only the
// public-root check, which cannot open a key file or read a passphrase.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const usage = `vernimp-release-sign COMMAND

  ceremony --publisher-key FILE --recovery-key FILE --pins FILE [--development]
  keygen   --key FILE --public FILE
  rotate   --key RECOVERY --pins FILE --new-publisher HEX --generation N --out FILE
  sign     --key PUBLISHER --pins FILE --archive FILE --github-sha256 HEX
           --tag vX.Y.Z --commit SHA --rebuild-sha256 HEX [--rotation FILE]
           [--out-dir DIR] [--repo OWNER/REPO]
  verify-agent --pins FILE [--rotation FILE] --signature FILE
           (--archive FILE --archive-sha256 HEX | --manifest FILE)
           [--agent FILE --platform GOOS/GOARCH]
  check-embedded [--mode]

verify-agent needs no key. It lists the agent executables that hosts holding
--pins accept from the signature, as agents check before downloading.

Private keys are encrypted. The command reads passphrases without echo on the
terminal. Sign offline and transfer only the signature to the upload machine.
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "vernimp-release-sign:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		_, err := io.WriteString(out, usage)
		return err
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	switch args[0] {
	case "check-embedded":
		mode := f.Bool("mode", false, "")
		if err := parse(f, args[1:]); err != nil {
			return err
		}
		return checkEmbedded(updates.EmbeddedPins(), *mode, out)
	case "ceremony", "keygen":
		return generate(f, args)
	case "rotate":
		return rotate(f, args[1:])
	case "sign":
		return sign(f, args[1:], out)
	case "verify-agent":
		return verifyAgent(f, args[1:], out)
	default:
		return errors.New("unknown command; see --help")
	}
}

func checkEmbedded(pins updates.Pins, mode bool, out io.Writer) error {
	if pins.Publisher == "" && pins.Recovery == "" {
		if mode {
			_, err := fmt.Fprintln(out, "unsigned")
			return err
		}
		_, err := fmt.Fprintln(out, "unsigned release: no publisher pins compiled in")
		return err
	}
	if _, err := pins.Trust(); err != nil {
		return err
	}
	if mode {
		_, err := fmt.Fprintln(out, "signed")
		return err
	}
	return nil
}

func parse(f *flag.FlagSet, args []string, required ...*string) error {
	if f.Parse(args) != nil || f.NArg() != 0 {
		return errors.New("invalid arguments; see --help")
	}
	for _, s := range required {
		if *s == "" {
			return errors.New("missing required arguments; see --help")
		}
	}
	return nil
}

type outputFile struct {
	name string
	data []byte
	mode os.FileMode
}

// Each output must be new. Remove only files created by this invocation if a
// later write fails, so a retry never overwrites an existing key or signature.
func writeNew(outputs ...outputFile) error {
	var created []string
	for _, output := range outputs {
		f, err := os.OpenFile(output.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, output.mode)
		if err == nil {
			created = append(created, output.name)
			_, err = f.Write(output.data)
			if err == nil {
				err = f.Sync()
			}
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			for _, name := range created {
				_ = os.Remove(name)
			}
			return errors.New("could not write new output files; check paths, permissions and existing files")
		}
	}
	return nil
}

func newEncryptedKey(label string) (ed25519.PublicKey, []byte, error) {
	first, err := readPassphrase(label + " passphrase: ")
	if err != nil {
		return nil, nil, err
	}
	defer clear(first)
	second, err := readPassphrase("Repeat " + label + " passphrase: ")
	if err != nil {
		return nil, nil, err
	}
	defer clear(second)
	if !bytes.Equal(first, second) {
		return nil, nil, errors.New("passphrases did not match")
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	defer clear(private)
	encrypted, err := sealKey(private, first)
	return public, encrypted, err
}

func generate(f *flag.FlagSet, args []string) error {
	if args[0] == "keygen" {
		key := f.String("key", "", "")
		pub := f.String("public", "", "")
		if err := parse(f, args[1:], key, pub); err != nil {
			return err
		}
		public, encrypted, err := newEncryptedKey("replacement publisher")
		if err != nil {
			return err
		}
		return writeNew(outputFile{*key, encrypted, 0600}, outputFile{*pub, []byte(hex.EncodeToString(public) + "\n"), 0644})
	}
	publisherKey := f.String("publisher-key", "", "")
	recoveryKey := f.String("recovery-key", "", "")
	file := f.String("pins", "", "")
	development := f.Bool("development", false, "")
	if err := parse(f, args[1:], publisherKey, recoveryKey, file); err != nil {
		return err
	}
	publisher, first, err := newEncryptedKey("publisher")
	if err != nil {
		return err
	}
	recovery, second, err := newEncryptedKey("recovery")
	if err != nil {
		return err
	}
	pinSet := updates.Pins{Schema: 1, Publisher: hex.EncodeToString(publisher), Recovery: hex.EncodeToString(recovery), Development: *development}
	if _, err := pinSet.Trust(); err != nil {
		return err
	}
	pins, err := json.Marshal(pinSet)
	if err != nil {
		return err
	}
	return writeNew(outputFile{*publisherKey, first, 0600}, outputFile{*recoveryKey, second, 0600}, outputFile{*file, append(pins, '\n'), 0644})
}

func loadKey(name, prompt string) (ed25519.PrivateKey, error) {
	raw, err := installer.ReadReleaseMetadata(name)
	if err != nil {
		return nil, errors.New("could not read bounded encrypted key file")
	}
	passphrase, err := readPassphrase(prompt)
	if err != nil {
		return nil, err
	}
	defer clear(passphrase)
	return openKey(raw, passphrase)
}

func loadPins(name string) (updates.Pins, error) {
	raw, err := installer.ReadReleaseMetadata(name)
	if err != nil {
		return updates.Pins{}, err
	}
	return updates.ParsePins(raw)
}

func rotate(f *flag.FlagSet, args []string) error {
	key := f.String("key", "", "")
	pinFile := f.String("pins", "", "")
	publisher := f.String("new-publisher", "", "")
	generation := f.Uint64("generation", 0, "")
	out := f.String("out", "", "")
	if err := parse(f, args, key, pinFile, publisher, out); err != nil {
		return err
	}
	newKey := updates.ParsePublicKey(*publisher)
	if *generation == 0 || *generation > 1<<32-1 || newKey == nil {
		return errors.New("supply a positive 32-bit generation and a 64-character publisher public key")
	}
	pins, err := loadPins(*pinFile)
	if err != nil {
		return err
	}
	if *publisher == pins.Publisher {
		return errors.New("replacement publisher must differ from the original publisher")
	}
	recovery, err := loadKey(*key, "Recovery passphrase: ")
	if err != nil {
		return err
	}
	defer clear(recovery)
	if !bytes.Equal(recovery.Public().(ed25519.PublicKey), updates.ParsePublicKey(pins.Recovery)) {
		return errors.New("key file does not hold the pinned recovery key")
	}
	r, err := updates.SignRotation(uint32(*generation), newKey, recovery)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeNew(outputFile{*out, append(raw, '\n'), 0644})
}

func sign(f *flag.FlagSet, args []string, out io.Writer) error {
	key := f.String("key", "", "")
	pinFile := f.String("pins", "", "")
	archive := f.String("archive", "", "")
	digest := f.String("github-sha256", "", "")
	tag := f.String("tag", "", "")
	commit := f.String("commit", "", "")
	rebuild := f.String("rebuild-sha256", "", "")
	rotationFile := f.String("rotation", "", "")
	dir := f.String("out-dir", ".", "")
	repo := f.String("repo", "Rismondo-NET/VERNIMP", "")
	if err := parse(f, args, key, pinFile, archive, digest, tag, commit, rebuild); err != nil {
		return err
	}
	version, tagged := strings.CutPrefix(*tag, "v")
	if !tagged || !updates.ValidSigningVersion(version, *commit) || !updates.ValidRepository(*repo) {
		return errors.New("invalid release tag or GitHub repository")
	}
	sum := strings.ToLower(strings.TrimPrefix(*digest, "sha256:"))
	if !strings.EqualFold(*rebuild, sum) {
		return errors.New("independent local rebuild SHA-256 does not match GitHub's archive digest")
	}
	pins, err := loadPins(*pinFile)
	if err != nil {
		return err
	}
	if !updates.ValidVersion(version) && !pins.Development {
		return errors.New("development releases require pins created with ceremony --development")
	}
	if updates.ValidVersion(version) && pins.Development {
		return errors.New("stable releases require production publisher pins")
	}
	trust, err := pins.Trust()
	if err != nil {
		return err
	}
	var rotation *updates.Rotation
	if *rotationFile != "" {
		raw, err := installer.ReadReleaseMetadata(*rotationFile)
		if err != nil {
			return err
		}
		rotation, err = updates.ParseRotation(raw)
		if err != nil {
			return err
		}
		if _, err := trust.WithRotation(rotation); err != nil {
			return err
		}
	}
	identity, manifest, err := installer.InspectSigningArchive(*archive, sum, version, *commit)
	if err != nil {
		return err
	}
	private, err := loadKey(*key, "Publisher passphrase: ")
	if err != nil {
		return err
	}
	proof, err := updates.SignRelease(identity, manifest, private, rotation)
	clear(private)
	if err != nil {
		return err
	}
	if err := trust.Verify(identity, manifest, proof); err != nil {
		return err
	}
	wire, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	name := updates.SignatureName(version)
	if err := writeNew(outputFile{filepath.Join(*dir, name), append(wire, '\n'), 0644}); err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrote %s for %s (key %s, generation %d).\n", name, *tag, proof.Key, proof.Generation)
	if updates.ValidVersion(version) {
		ghArgs := []string{"release", "upload", "--repo", *repo, *tag, "--", name}
		fmt.Fprintf(out, "From the signature output directory, run: gh %s\n", strings.Join(ghArgs, " "))
	}
	return nil
}
