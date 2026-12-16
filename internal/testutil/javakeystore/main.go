// Command javakeystore exercises the local Java validator and JSSE over loopback.
// Run from the repository root with javac (JDK 9+) and the target java on PATH.
package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const hostname = "portal.example.test"

type identity struct {
	key  crypto.Signer
	cert *x509.Certificate
}

func issue(now time.Time, serial int64, ca bool, policy pki.KeyPolicy, parent identity) (identity, error) {
	key, err := pki.GenerateKey(policy)
	if err != nil {
		return identity{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: fmt.Sprintf("fixture-%d", serial)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: ca,
	}
	if ca {
		tpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tpl.DNSNames = []string{hostname}
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	if parent.cert == nil {
		parent = identity{key, tpl}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent.cert, key.Public(), parent.key)
	if err != nil {
		return identity{}, err
	}
	cert, err := x509.ParseCertificate(der)
	return identity{key, cert}, err
}

func command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{}
	return cmd
}

func expectRefusal(cmd *exec.Cmd) error {
	var status *exec.ExitError
	output, err := cmd.CombinedOutput()
	defer clear(output)
	if !errors.As(err, &status) || status.ExitCode() != 1 || strings.TrimSpace(string(output)) != "Cannot load the service TLS identity." {
		return errors.New("expected exit 1 and only the generic preflight diagnostic")
	}
	return nil
}

func probe(ctx context.Context, server *exec.Cmd, config *tls.Config, leaf, issuer *x509.Certificate) error {
	stdout, err := server.StdoutPipe()
	if err != nil {
		return err
	}
	if err := server.Start(); err != nil {
		return err
	}
	defer func() {
		if server.ProcessState == nil {
			_ = server.Process.Kill()
			_ = server.Wait()
		}
	}()
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() {
		return errors.New("JSSE listener failed")
	}
	port, err := strconv.ParseUint(scanner.Text(), 10, 16)
	if err != nil || port == 0 {
		return errors.New("invalid loopback port")
	}
	dialer := tls.Dialer{Config: config}
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", scanner.Text()))
	if err != nil {
		return errors.New("TLS name or chain verification failed")
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	peer := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(peer) != 2 || !peer[0].Equal(leaf) || !peer[1].Equal(issuer) {
		return errors.New("unexpected serving certificate or intermediate")
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != 1 {
		return errors.New("service response failed")
	}
	// JSSE may wait for the peer's close_notify before the JVM exits.
	_ = conn.Close()
	return server.Wait()
}

func run(c clock.Clock) (result error) {
	ctx, cancel := clock.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "vernimp-java-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(dir)) }()
	for _, tool := range []string{"javac", "java"} {
		version, err := command(ctx, tool, "-version").CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s version: %w", tool, err)
		}
		fmt.Println(strings.TrimSpace(string(version)))
	}
	if err := command(ctx, "javac", "--release", "8", "-d", dir, "worker/java/CheckKeyStore.java", "internal/testutil/javakeystore/Loopback.java").Run(); err != nil {
		return fmt.Errorf("compile Java sources: %w", err)
	}
	password := vault.SecretString(rand.Text() + rand.Text())
	defer password.Zero()
	tlsDir := filepath.Join(dir, "tls")
	if err := os.Mkdir(tlsDir, 0700); err != nil {
		return err
	}
	secret, store := filepath.Join(dir, "password"), filepath.Join(tlsDir, "service.p12")
	if err := os.WriteFile(secret, password.Reveal(), 0600); err != nil {
		return err
	}
	now := c.Now()
	root, err := issue(now, 1, true, pki.ECDSAP256, identity{})
	if err != nil {
		return err
	}
	issuer, err := issue(now, 2, true, pki.ECDSAP256, root)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	config := &tls.Config{RootCAs: roots, ServerName: hostname, Time: c.Now, MinVersion: tls.VersionTLS12}
	first, err := issue(now, 3, false, pki.ECDSAP256, issuer)
	if err != nil {
		return err
	}
	next, err := issue(now, 4, false, pki.RSA3072, issuer)
	if err != nil {
		return err
	}
	encode := func(id identity) ([]byte, error) {
		return pki.EncodePFX(id.key, pki.Bundle{Leaf: id.cert, Chain: []*x509.Certificate{issuer.cert}}, password)
	}
	a, err := encode(first)
	if err != nil {
		return err
	}
	defer clear(a)
	b, err := encode(next)
	if err != nil {
		return err
	}
	defer clear(b)
	java := func(class, file string) *exec.Cmd {
		return command(ctx, "java", "-cp", dir, class, store, file)
	}
	for i, step := range []struct {
		name string
		data []byte
		leaf *x509.Certificate
	}{{"first delivery", a, first.cert}, {"renewal", b, next.cert}, {"rollback", a, first.cert}} {
		if err := os.WriteFile(store, step.data, 0600); err != nil {
			return err
		}
		if err := java("CheckKeyStore", secret).Run(); err != nil {
			return fmt.Errorf("local preflight: %w", err)
		}
		if i == 0 {
			// A stale, loadable store remains at the configured name.
			other := filepath.Join(tlsDir, "other.p12")
			if err := os.WriteFile(other, b, 0600); err != nil {
				return err
			}
			if err := expectRefusal(java("CheckKeyStore", secret)); err != nil {
				return fmt.Errorf("different delivery filename: %w", err)
			}
			if err := os.Remove(other); err != nil {
				return err
			}
			fmt.Println("PASS delivery to another filename in the same directory refused")
		}
		if i == 1 {
			wrong := filepath.Join(dir, "wrong")
			if err := os.WriteFile(wrong, []byte(rand.Text()+rand.Text()), 0600); err != nil {
				return err
			}
			if err := expectRefusal(java("CheckKeyStore", wrong)); err != nil {
				return fmt.Errorf("wrong password: %w", err)
			}
			fmt.Println("PASS wrong local password refused")
		}
		if err := probe(ctx, java("Loopback", secret), config, step.leaf, issuer.cert); err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
		fmt.Println("PASS", step.name, "TLS hostname, leaf and intermediate")
	}
	for _, tc := range []struct {
		length int
		ending string
		valid  bool
	}{{1, "\n", true}, {256, "\r\n", true}, {257, "", false}, {32, "\n\n", false}, {32, "\r", false}} {
		local := make([]byte, tc.length, tc.length+len(tc.ending))
		for i := 0; i < len(local); {
			i += copy(local[i:], rand.Text())
		}
		pass := vault.NewSecret(local)
		data, err := pki.EncodePFX(first.key, pki.Bundle{Leaf: first.cert, Chain: []*x509.Certificate{issuer.cert}}, pass)
		pass.Zero()
		local = append(local, tc.ending...)
		if err == nil {
			err = os.WriteFile(store, data, 0600)
		}
		clear(data)
		if err == nil {
			err = os.WriteFile(secret, local, 0600)
		}
		clear(local)
		if err != nil {
			return err
		}
		check := java("CheckKeyStore", secret)
		if tc.valid {
			err = check.Run()
		} else {
			err = expectRefusal(check)
		}
		if err != nil {
			return fmt.Errorf("password boundary (%d bytes, ending %q): %w", tc.length, tc.ending, err)
		}
	}
	fmt.Println("PASS local password lengths and line endings")
	return nil
}

func main() {
	if err := run(clock.Real()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
