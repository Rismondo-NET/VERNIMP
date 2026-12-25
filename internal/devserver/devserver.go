// Package devserver runs the real application against in-process doubles, for
// developing the console and for its behaviour check, and for nothing else.
//
// It starts internal/app with a temporary database and generated keys, the lab
// CA and its DNS server, and the FortiOS double, all on loopback, in the lab
// environment. It refuses to listen anywhere but on a loopback address, it
// registers no DNS provider except the ones the caller passes in (the lab one,
// and optionally a second stand-in for a production provider), it has no
// staging directory and no production device list, so the guard of the real
// server turns every other destination away. It holds no credential: every
// secret is generated at start and everything it creates is removed at Close.
//
// Production, as far as a loopback server can stand in for it: a second FortiOS
// double, and a second DNS provider the caller registers that is not marked lab
// only. Nothing is relaxed in the application: a production-labelled certificate
// and system run on these doubles, the rules that decide whether an action is a
// production action (and so needs an approval) are the real ones, and only the
// one extra provider, which exists in this development binary alone, is given a
// loopback allowance. See Info.Production.
//
// A second, plain-HTTP listener (also loopback) is the control port. It tells
// the check where the doubles are and makes them misbehave.
package devserver

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmednsdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/baodouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/rfc2136double"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// productionHostAddress is where the production worker host fixture claims to be. 203.0.113.0/24 is a
// documentation range (RFC 5737): no real machine has it, and nothing connects to it.
const productionHostAddress = "203.0.113.5"

// Options configure Start.
type Options struct {
	// Adapters and DNS are the registries the real server would get. Only the
	// command names concrete ones (the repository's architecture rule).
	Adapters           *adapters.Registry
	PersistentAdapters []func(*store.DB) adapters.Adapter
	DNS                *dnsprovider.Registry
	// AdapterType and DNSProviderID are the identifiers of the registered
	// adapter and DNS provider that the doubles stand in for. They are only
	// reported, so the check can fill in the forms.
	AdapterType, DNSProviderID string
	WorkerAdapter              string
	DNSFixtures                bool
	// ProductionDNSProviderID is the identifier of a registered DNS provider
	// that is not lab only and reaches the same lab DNS server. Empty: none.
	ProductionDNSProviderID string
	// StaticDir and BrandDir are the console files.
	StaticDir, BrandDir string
	// Listen and ControlListen are loopback addresses; port 0 picks a free one.
	Listen, ControlListen string
	// Limits are the sign-in and anonymous request limits; zero fields keep the
	// server's defaults.
	Limits httpapi.Limits
	// Log receives the server's log lines; nil discards them.
	Log io.Writer
}

// Info is what the control port reports at /info.
type Info struct {
	URL        string `json:"url"`
	ControlURL string `json:"controlUrl"`
	// TLSSPKI is the base64 SHA-256 of the console certificate's public key.
	TLSSPKI string `json:"tlsSpkiSha256"`
	// TLSCertPEM is the console certificate itself (public material).
	TLSCertPEM     string `json:"tlsCertPem"`
	ESTURL         string `json:"estUrl"`
	BootstrapToken string `json:"bootstrapToken"`
	AdapterType    string `json:"adapterType"`
	DNSProviderID  string `json:"dnsProviderId"`
	Zones          string `json:"zone"`
	CA             struct {
		DirectoryURL  string `json:"directoryUrl"`
		TLSRootsPEM   string `json:"tlsRootsPem"`
		IssuerRootPEM string `json:"issuerRootsPem"`
	} `json:"ca"`
	DNS struct {
		ManagementURL string `json:"managementUrl"`
		DNSAddress    string `json:"dnsAddress"`
	} `json:"dns"`
	DNSExamples *DNSExamples `json:"dnsExamples,omitempty"`
	// SignIn is what to enter in the sign-in settings: the identifiers of the
	// stand-in directory.
	SignIn struct {
		TenantID string `json:"tenantId"`
		ClientID string `json:"clientId"`
	} `json:"signIn"`
	// SecretStore is a stand-in for OpenBao. secret/network/firewall there holds
	// the token of the device.
	SecretStore struct {
		Address     string `json:"address"`
		TLSRootsPEM string `json:"tlsRootsPem"`
		RoleID      string `json:"roleId"`
		SecretID    string `json:"secretId"`
	} `json:"secretStore"`
	WorkerURL string     `json:"workerUrl,omitempty"`
	Device    DeviceInfo `json:"device"`
	// Production is what a check needs to stand up objects labelled production:
	// a second device, so that its faults are independent of the first one, and
	// the id of the DNS provider that may be used for a production profile.
	Production struct {
		DNSProviderID string     `json:"dnsProviderId"`
		Device        DeviceInfo `json:"device"`
	} `json:"production"`
}

// DNSExamples contains only the fixture addresses. Generated test credentials
// are kept in the devserver and are used by its fixture setup, not printed.
type DNSExamples struct {
	RFC2136Address string `json:"rfc2136Address"`
	AcmeDNSURL     string `json:"acmeDnsUrl"`
	AcmeDNSAddress string `json:"acmeDnsAddress"`
}

// DeviceInfo says where a FortiOS double is and how to reach it.
type DeviceInfo struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	ServicePort int    `json:"servicePort"`
	AuthPort    int    `json:"authPort"`
	SAMLPort    int    `json:"samlPort"`
	Token       string `json:"token"`
	Pin         string `json:"pin"`
}

func deviceInfo(d *fortiosdouble.Double) DeviceInfo {
	return DeviceInfo{Host: d.Host, Port: d.Port, ServicePort: d.ServicePort, AuthPort: d.AuthPort, SAMLPort: d.SAMLPort, Token: d.Token, Pin: d.FactoryPin()}
}

// Server is a running development server.
type Server struct {
	Info Info

	app             *app.App
	appOptions      app.Options
	fixtureMu       sync.Mutex
	restoreURL      string
	stopRestore     func()
	dev             *fortiosdouble.Double
	prod            *fortiosdouble.Double // the second double, for objects labelled production
	ca              *pebbletest.Server
	graph           *graphdouble.Double // the Entra stand-in, once its fixture has run
	graphConnection string
	clk             clock.Clock
	worker          *http.Server
	asking          *workerdouble.Double // the last computer that asked to join without a code
	asked           int                  // how many computers did
	dnsFixtures     *dnsFixtures
	directory       *entradouble.Double
	shim            *shim
	tmp             string
	cancel          context.CancelFunc
	done            chan struct{} // closed when the application stopped serving
	stop            chan struct{} // closed when the control port asks for shutdown
	once            sync.Once

	control *http.Server
	runErr  error
	closed  sync.Once

	faultMu     sync.Mutex
	current     fortiosdouble.Faults
	currentProd fortiosdouble.Faults
	// serial and prodSerial are what the two devices called themselves at start.
	serial, prodSerial string
}

// ProductionStandIn registers a lab DNS provider a second time under another
// id, without the lab-only mark, so that a DNS profile labelled production can
// be made and used against the lab DNS server on loopback.
//
// The application's own rules are unchanged: a production profile may not allow
// loopback, and a provider that is not lab only may be used in any environment.
// What this definition alone does is give the one lab server it reaches the
// loopback allowance the production label takes away. It exists only in the
// development command; the real server registers no such thing.
func ProductionStandIn(lab dnsprovider.Definition, id, displayName string) dnsprovider.Definition {
	def := lab
	def.ID, def.DisplayName, def.LabOnly = id, displayName, false
	inner := lab.New
	def.New = func(credential vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
		env.Policy = netguard.Policy{AllowLoopback: true}
		return inner(credential, env)
	}
	return def
}

// LoopbackDNSFixture marks a provider as lab-only in this binary. Its guarded
// addresses are restricted to literal loopback by the lab CIDR policy.
func LoopbackDNSFixture(def dnsprovider.Definition) dnsprovider.Definition {
	def.LabOnly = true
	newProvider := def.New
	loopback, err := netguard.ParseAddressList([]string{"127.0.0.0/8", "::1"})
	if err != nil {
		panic(err) // checked constants, not operator input
	}
	def.New = func(credential vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
		env.Policy = netguard.Policy{AllowLoopback: true, Within: &loopback}
		return newProvider(credential, env)
	}
	return def
}

// RequireLoopback accepts only an IP literal that is a loopback address, with a
// port. A host name is refused because it could resolve anywhere.
func RequireLoopback(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%q is not host:port: %w", address, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("%q is not a loopback address: the development server listens on loopback only", address)
	}
	return nil
}

func randomText(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// Start launches everything. It returns when the console answers.
func Start(ctx context.Context, opt Options) (srv *Server, err error) {
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:0"
	}
	if opt.ControlListen == "" {
		opt.ControlListen = "127.0.0.1:0"
	}
	for _, a := range []string{opt.Listen, opt.ControlListen} {
		if err := RequireLoopback(a); err != nil {
			return nil, err
		}
	}
	if opt.Adapters == nil || opt.DNS == nil {
		return nil, errors.New("devserver: the adapter and DNS registries are required")
	}
	if opt.Log == nil {
		opt.Log = io.Discard
	}
	tmp, err := os.MkdirTemp("", "vernimp-dev-")
	if err != nil {
		return nil, err
	}
	s := &Server{tmp: tmp, shim: &shim{base: tmp}, done: make(chan struct{}), stop: make(chan struct{})}
	defer func() {
		if r := recover(); r != nil {
			f, ok := r.(fatal)
			if !ok {
				panic(r)
			}
			err = fmt.Errorf("devserver: %s", f.message)
		}
		if err != nil {
			s.Close()
			srv = nil
		}
	}()

	s.ca = pebbletest.Start(s.shim)
	s.dev = fortiosdouble.Start(s.shim)
	s.prod = fortiosdouble.Start(s.shim)
	bao := baodouble.New(s.shim)
	bao.Set("secret/network/firewall", map[string]any{"token": deviceInfo(s.dev).Token, "owner": "network"})
	bao.Set("secret/dns/example", map[string]any{"secret": base64.StdEncoding.EncodeToString([]byte("invented value")), "owner": "network"})
	s.Info.SecretStore.Address, s.Info.SecretStore.TLSRootsPEM = bao.URL, bao.RootsPEM()
	s.Info.SecretStore.RoleID, s.Info.SecretStore.SecretID = bao.RoleID, bao.SecretID
	s.serial, s.prodSerial = s.dev.Serial(), s.prod.Serial()

	clk := clock.Real()
	s.clk = clk
	if opt.DNSFixtures {
		update := rfc2136double.Start(s.shim, rfc2136double.Options{Zones: []string{"example.test"}, Now: clk.Now, ChallengeOnly: true})
		delegated := acmednsdouble.Start(s.shim, "delegated.example.test")
		s.Info.DNSExamples = &DNSExamples{RFC2136Address: update.Addr, AcmeDNSURL: delegated.URL, AcmeDNSAddress: delegated.DNSAddr}
		s.dnsFixtures = &dnsFixtures{update: update, delegated: delegated}
	}
	kek := make([]byte, 32)
	if _, err = rand.Read(kek); err != nil {
		return nil, err
	}
	token, err := randomText(36)
	if err != nil {
		return nil, err
	}
	certPath, keyPath, spki, err := writeServerCertificate(tmp, clk)
	if err != nil {
		return nil, err
	}
	// The stand-in directory answers as "localhost" with the console's own
	// certificate: another site than the console at 127.0.0.1, as the real one
	// is, and trusted by the same pin.
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	s.directory = entradouble.Start(s.shim, clk, entradouble.Options{Certificate: &pair})
	for name, data := range map[string][]byte{"kek": kek, "bootstrap": []byte(token + "\n")} {
		if err = os.WriteFile(filepath.Join(tmp, name), data, 0o600); err != nil {
			return nil, err
		}
	}
	est, err := freeLoopbackAddress()
	if err != nil {
		return nil, err
	}
	cfg := app.Config{
		ESTListen:          est,
		Database:           filepath.Join(tmp, "vernimp.db"),
		KEKFile:            filepath.Join(tmp, "kek"),
		BootstrapTokenFile: filepath.Join(tmp, "bootstrap"),
		TLSCert:            certPath,
		TLSKey:             keyPath,
		AllowedHosts:       []string{"127.0.0.1", "localhost"},
		// Only the lab doubles on loopback are devices. No staging device list,
		// no production device list, and no staging CA directory: an empty,
		// non-nil list means none, not the public default.
		LabNetworks: []string{"127.0.0.0/8"},
		// The one production device address of this server: a documentation address that is not a real
		// machine. The production worker host fixture is relabelled to it; nothing connects to it.
		DeviceAllowCIDRs:   []string{productionHostAddress + "/32"},
		StagingDirectories: []string{},
		StaticDir:          opt.StaticDir,
		BrandDir:           opt.BrandDir,
		TickSeconds:        1,
	}
	appOptions := app.Options{Create: true, Clock: clk, Adapters: opt.Adapters, PersistentAdapters: opt.PersistentAdapters, DNS: opt.DNS, WorkerAdapter: opt.WorkerAdapter,
		Log: logging.New(opt.Log, slog.LevelInfo), Version: "development",
		// Fixed-host adapters can reach only explicitly installed doubles.
		FixedTestNetwork: &deploy.FixedTestNetwork{},
		// The doubles are on loopback and the names are not in any public zone:
		// the resolvers of the developer's machine are not asked.
		HostResolvers: func() []string { return nil }}
	if opt.WorkerAdapter != "" {
		// A separately bound loopback listener below exposes the real worker handler.
		// The non-empty setting makes app.New construct the worker channel.
		cfg.WorkerListen = "127.0.0.1:0"
	}
	s.appOptions = appOptions
	s.app, err = app.New(ctx, cfg, appOptions)
	if err != nil {
		return nil, err
	}
	// The console shows the fingerprint of the internal CA and offers its certificate, as it does after
	// `vernimpd init`: the development server has one, made in its own throw-away database.
	if err := s.app.EnsureInternalCA(ctx); err != nil {
		_ = s.app.Close()
		return nil, err
	}
	if opt.WorkerAdapter != "" {
		if err := s.startWorkerListener(); err != nil {
			return nil, err
		}
		s.app.Config.WorkerListen = ""
	}
	s.app.API.Limits = opt.Limits
	// No product setting lets a secret store be on loopback. Its stand-in is.
	s.app.Service.SecretStores.Policies = func() []netguard.Policy {
		return []netguard.Policy{s.app.Service.Environments.DevicePolicy(store.EnvLab, true)}
	}
	// Retries wait seconds, not minutes, so a failure shows while someone is looking.
	s.app.Engine.Policy = engine.Policy{MaxAttempts: 3, BaseDelay: time.Second, MaxDelay: 3 * time.Second, Jitter: 0.2, PollInterval: 500 * time.Millisecond, MaxPolls: 600}

	web, err := net.Listen("tcp", opt.Listen)
	if err != nil {
		return nil, err
	}
	ctl, err := net.Listen("tcp", opt.ControlListen)
	if err != nil {
		_ = web.Close()
		return nil, err
	}
	if err := s.useDirectory(s.app, web.Addr().String()); err != nil {
		_, _ = web.Close(), ctl.Close()
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	go func() {
		s.runErr = s.app.Run(runCtx, web)
		close(s.done)
	}()

	i := &s.Info
	i.URL = "https://" + web.Addr().String()
	i.ControlURL = "http://" + ctl.Addr().String()
	i.TLSSPKI, i.BootstrapToken, i.ESTURL = spki, token, s.app.Service.ESTOrigin
	if pemBytes, readErr := os.ReadFile(certPath); readErr == nil {
		i.TLSCertPEM = string(pemBytes)
	}
	i.AdapterType, i.DNSProviderID, i.Zones = opt.AdapterType, opt.DNSProviderID, "example.test"
	i.SignIn.TenantID, i.SignIn.ClientID = entradouble.Tenant, entradouble.Client
	i.CA.DirectoryURL, i.CA.TLSRootsPEM, i.CA.IssuerRootPEM = s.ca.DirectoryURL, s.ca.TLSRootsPEM, s.ca.IssuerRootPEM
	i.DNS.ManagementURL, i.DNS.DNSAddress = s.ca.ManagementURL, s.ca.DNSAddress
	i.Device = deviceInfo(s.dev)
	i.Production.Device = deviceInfo(s.prod)
	i.Production.DNSProviderID = opt.ProductionDNSProviderID

	s.control = &http.Server{Handler: s.controlHandler(), ReadHeaderTimeout: headerTimeout}
	go func() { _ = s.control.Serve(ctl) }()
	return s, nil
}

// Done is closed when the application stopped, or the control port asked to.
func (s *Server) Done() <-chan struct{} { return s.stop }

// Close stops everything and removes every file it made.
func (s *Server) Close() {
	s.closed.Do(func() {
		if s.control != nil {
			stop, done := clock.WithTimeout(context.Background(), closeTimeout)
			_ = s.control.Shutdown(stop)
			done()
		}
		s.fixtureMu.Lock()
		if s.stopRestore != nil {
			s.stopRestore()
		}
		s.fixtureMu.Unlock()
		if s.worker != nil {
			_ = s.worker.Close()
		}
		if s.cancel != nil {
			s.cancel()
			<-s.done
		}
		if s.app != nil {
			_ = s.app.Close()
		}
		s.shim.close()
		_ = os.RemoveAll(s.tmp)
	})
}

// ---- the control port ----

func (s *Server) controlHandler() http.Handler {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	mux.HandleFunc("GET /info", func(w http.ResponseWriter, _ *http.Request) { reply(w, http.StatusOK, s.Info) })
	mux.HandleFunc("GET /faults", func(w http.ResponseWriter, _ *http.Request) { reply(w, http.StatusOK, s.faults()) })
	mux.HandleFunc("PUT /faults", func(w http.ResponseWriter, r *http.Request) {
		var f fortiosdouble.Faults
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
		d.DisallowUnknownFields()
		if err := d.Decode(&f); err != nil {
			reply(w, http.StatusBadRequest, map[string]string{"error": "not a set of device faults"})
			return
		}
		s.setFaults(f)
		reply(w, http.StatusOK, f)
	})
	mux.HandleFunc("POST /scenario/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		f, ok := scenarios[name]
		if !ok {
			reply(w, http.StatusNotFound, map[string]any{"error": "unknown scenario", "scenarios": scenarioNames()})
			return
		}
		// ?device=production applies the device faults to the second double only,
		// ?device=both to both; without it the first double is the one.
		target := r.URL.Query().Get("device")
		if target != "" && target != "production" && target != "both" {
			reply(w, http.StatusBadRequest, map[string]any{"error": "device must be production, both or empty"})
			return
		}
		s.ca.ClearFaults()
		if target != "production" {
			s.setFaults(f.device)
			s.dev.SetSerial(serialFor(f, s.serial))
		}
		if target == "production" || target == "both" {
			s.setProductionFaults(f.device)
			s.prod.SetSerial(serialFor(f, s.prodSerial))
		}
		if f.ca != nil {
			s.ca.Inject(*f.ca)
		}
		reply(w, http.StatusOK, map[string]any{"scenario": name, "does": f.does})
	})
	mux.HandleFunc("POST /fixture/{name}", func(w http.ResponseWriter, r *http.Request) {
		var result any = map[string]bool{"ok": true}
		var err error
		switch r.PathValue("name") {
		case "dns-providers":
			err = s.seedDNS(r.Context())
		case "host-pending", "host-active", "host-silent":
			err = s.seedHost(r.Context(), r.PathValue("name")[len("host-"):])
		case "host-asks":
			err = s.askToJoin(r.Context(), r.URL.Query().Get("name"))
		case "host-reports":
			err = s.reportHost(r.Context())
		case "host-works":
			err = s.workAsLinux(r.Context(), r.URL.Query().Get("allowed") == "true", r.URL.Query().Get("harbor") == "true")
		case "backup", "backup-stale":
			result, err = s.makeBackup(r.Context(), r.PathValue("name") == "backup-stale")
		case "renewal-window", "renewal-due":
			err = s.renewalFixture(r.Context(), r.URL.Query().Get("certificate"), r.PathValue("name") == "renewal-due")
		case "orders-aged":
			err = s.ageOrders(r.Context(), r.URL.Query().Get("certificate"))
		case "orders-recent":
			err = s.recentOrders(r.Context(), r.URL.Query().Get("certificate"))
		case "sign-in-register":
			err = s.registerSignInCertificate(r.Context())
		case "update-offer":
			err = s.offerRelease()
		case "update-root":
			result, err = s.takeUpdateRequest()
		case "update-finish":
			err = s.finishUpdateStep()
		case "directory-down":
			s.directory.Set(entradouble.Faults{Down: true})
		case "directory-up":
			s.directory.Set(entradouble.Faults{})
		case "ca-without-renewal-window":
			s.ca.DisableARI()
		case "entra", "entra-expiring":
			result, err = s.seedEntra(r.Context(), r.PathValue("name") == "entra-expiring")
		case "entra-register-prepared":
			err = s.registerPrepared(r.Context())
		case "host-production":
			err = s.seedHost(r.Context(), "production")
		case "legacy-production-consumer":
			err = s.seedLegacyProductionConsumer(r.Context(), r.URL.Query().Get("consumer"))
		case "ca-signed":
			result, err = s.signAsParent(r.Context(), r.URL.Query().Get("ca"), r.URL.Query().Get("serversOnly") == "true")
		case "restore-quarantine":
			var restored string
			restored, err = s.startRestored(r.Context())
			result = map[string]string{"url": restored}
		default:
			reply(w, http.StatusNotFound, map[string]string{"error": "Unknown fixture."})
			return
		}
		if err != nil {
			reply(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		reply(w, http.StatusOK, result)
	})
	mux.HandleFunc("GET /device", func(w http.ResponseWriter, r *http.Request) {
		dev := s.dev
		if r.URL.Query().Get("device") == "production" {
			dev = s.prod
		}
		admin, auth, saml, inspection := dev.Selected()
		reply(w, http.StatusOK, map[string]any{
			"servedFingerprint": dev.ServedFingerprint(), "adminCertificate": admin, "authCertificate": auth, "samlCertificate": saml,
			"inspectionCertificates": inspection, "objects": dev.ObjectNames(), "writes": dev.Writes(), "factoryFingerprint": dev.FactoryFingerprint(),
		})
	})
	mux.HandleFunc("POST /shutdown", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusAccepted, map[string]string{"status": "stopping"})
		s.once.Do(func() { close(s.stop) })
	})
	return mux
}

// serialFor is what a device calls itself under a scenario: its own serial
// number, or the one of the unit that took over its address.
func serialFor(f scenario, own string) string {
	if f.otherDevice {
		return replacementSerial
	}
	return own
}

func (s *Server) faults() fortiosdouble.Faults {
	s.faultMu.Lock()
	defer s.faultMu.Unlock()
	return s.current
}

func (s *Server) setFaults(f fortiosdouble.Faults) {
	s.faultMu.Lock()
	s.current = f
	s.faultMu.Unlock()
	s.dev.SetFaults(f)
}

func (s *Server) setProductionFaults(f fortiosdouble.Faults) {
	s.faultMu.Lock()
	s.currentProd = f
	s.faultMu.Unlock()
	s.prod.SetFaults(f)
}

// Files lists the directories Close removes.
func (s *Server) Files() []string { return []string{s.tmp} }
