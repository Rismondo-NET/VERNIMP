package app

import (
	"bytes"
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	// Every order has a file of its own, so that no command replaces the order
	// of another one and only the order that was carried out is removed.
	settingsOrderPrefix   = "server-settings-reset-"
	settingsOrderPurpose  = "server settings reset v1"
	settingsOrderLifetime = time.Hour
	// settingsOrderWait is how long the command waits for a running service,
	// which looks for orders every two seconds.
	settingsOrderWait = 10 * time.Second
)

// A settingsOrder is the request of a person with root access to take one
// saved setting back. As with adminRecovery the service carries it out, so
// nobody else writes to a database, and the MAC proves that its author can
// read the installation key.
type settingsOrder struct {
	Key     string `json:"setting"`
	Actor   string `json:"actor"`
	Issued  int64  `json:"issued_ms"`
	Expires int64  `json:"expires_ms"`
	MAC     string `json:"mac,omitempty"`
}

func (o settingsOrder) mac(v *vault.Vault) (string, error) {
	o.MAC = ""
	body, err := json.Marshal(o)
	if err != nil {
		return "", err
	}
	sum, err := v.MAC(settingsOrderPurpose, body)
	return hex.EncodeToString(sum), err
}

// ResetSetting leaves the order for the service and says what became of it.
func ResetSetting(ctx context.Context, cfg Config, clk clock.Clock, actor, key string, out io.Writer) error {
	d, ok := serversettings.Find(key)
	if !ok {
		return fmt.Errorf("%q is not a setting; `vernimpd settings show` lists them", key)
	}
	if !d.Editable() {
		return fmt.Errorf("%s is not changed in the console, so there is nothing to take back", key)
	}
	cfg = OfflineConfig(cfg)
	v, err := vault.Load(cfg.KEKFile, cfg.KEKVersion)
	if err != nil {
		return err
	}
	defer v.Zero()
	// Only the key needs root. The rest happens in the directory of the service.
	if err := becomeService(cfg); err != nil {
		return err
	}
	before, running, err := savedInConsole(ctx, cfg, key)
	if err != nil {
		return fmt.Errorf("the settings saved in the console cannot be read: %w", err)
	}
	if !before {
		_, err := fmt.Fprintf(out, "Nothing is saved in the console for %s. The value of the configuration file applies already, and nothing was changed.\n", key)
		return err
	}
	now := clk.Now()
	order := settingsOrder{Key: key, Actor: actor, Issued: now.UnixMilli(), Expires: now.Add(settingsOrderLifetime).UnixMilli()}
	if order.MAC, err = order.mac(v); err != nil {
		return err
	}
	body, err := json.Marshal(order)
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(cfg.Database), settingsOrderPrefix+store.NewID("order")+".json")
	if err := writeOrder(cfg, path, append(body, '\n')); err != nil {
		return fmt.Errorf("the order could not be written: %w", err)
	}
	until := time.UnixMilli(order.Expires).UTC().Format("15:04 MST")
	if !running {
		_, err = fmt.Fprintf(out, "The service is not running. It takes back the saved value of %s at its next start, if that is before %s.\n", key, until)
		return err
	}
	for wait := settingsOrderWait; fileExists(path); wait -= settingsOrderWait / 20 {
		if wait <= 0 {
			_, err = fmt.Fprintf(out, "The service has not answered yet. It can be waiting for a running step before a restart. It takes back the saved value of %s as soon as it can, at the latest at its next start before %s. `vernimpd settings show` shows the result.\n", key, until)
			return err
		}
		if err := clk.Sleep(ctx, settingsOrderWait/20); err != nil {
			return err
		}
	}
	if after, _, err := savedInConsole(ctx, cfg, key); err != nil {
		return fmt.Errorf("the service took the order, but the result cannot be read: %w", err)
	} else if after {
		return fmt.Errorf("the service did not take back the saved value of %s; its log says why", key)
	}
	_, err = fmt.Fprintf(out, "The saved value of %s is taken back. The service restarts itself now and uses the value of the configuration file.\n", key)
	return err
}

// savedInConsole reports whether anything the console stored decides about one
// setting, and whether the service has its database open.
func savedInConsole(ctx context.Context, cfg Config, key string) (saved, running bool, err error) {
	row, address, _, running, err := savedSettings(ctx, cfg)
	if err != nil {
		return false, false, err
	}
	if value, ok := row.Saved[key]; ok && !bytes.Equal(value.Value, value.Start) {
		saved = true
	}
	if row.Trial != nil {
		if _, tried := row.Trial.Values[key]; tried {
			saved = true
		}
	}
	return saved || key == "public_url" && address != "", running, nil
}

// settingsOrders returns the valid orders, the oldest first. A file that is
// none is removed, so that it is reported once and not at every look.
func (a *App) settingsOrders(clk clock.Clock) []serversettings.Order {
	dir := filepath.Dir(a.Config.Database)
	entries, err := os.ReadDir(dir)
	if err != nil {
		a.Log.Error("orders to reset a server setting cannot be read", "error", err.Error())
		return nil
	}
	var orders []serversettings.Order
	issued := map[string]int64{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, settingsOrderPrefix) || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			continue
		}
		order, err := readSettingsOrder(path, info, a.Platform.Vault, clk.Now())
		if err != nil {
			a.Log.Error("the order to reset a server setting was refused", "error", err.Error())
			_ = os.Remove(path)
			continue
		}
		issued[name] = order.Issued
		orders = append(orders, serversettings.Order{Key: order.Key, Actor: order.Actor, ID: name})
	}
	slices.SortStableFunc(orders, func(x, y serversettings.Order) int { return cmp.Compare(issued[x.ID], issued[y.ID]) })
	return orders
}

func readSettingsOrder(path string, info os.FileInfo, v *vault.Vault, now time.Time) (settingsOrder, error) {
	var order settingsOrder
	if !info.Mode().IsRegular() || info.Size() > recoveryLimit {
		return order, errors.New("it is not a file of the reset command")
	}
	body, err := readOwnFile(path, recoveryLimit)
	if err != nil {
		return order, errors.New("it cannot be read")
	}
	if json.Unmarshal(body, &order) != nil {
		return order, errors.New("it is damaged")
	}
	want, err := order.mac(v)
	if err != nil {
		return order, err
	}
	if subtle.ConstantTimeCompare([]byte(want), []byte(order.MAC)) != 1 {
		return order, errors.New("it was not written with the key of this installation")
	}
	if at := now.UnixMilli(); at >= order.Expires || at < order.Issued-time.Minute.Milliseconds() {
		return order, errors.New("it has expired")
	}
	if d, ok := serversettings.Find(order.Key); !ok || !d.Editable() {
		return order, errors.New("it names an unknown setting")
	}
	return order, nil
}

func (a *App) settingsOrderDone(order serversettings.Order) {
	path := filepath.Join(filepath.Dir(a.Config.Database), order.ID)
	if err := errors.Join(os.Remove(path), syncRecoveryDir(filepath.Dir(path))); err != nil {
		a.Log.Error("the order to reset a server setting could not be removed", "error", err.Error())
	}
}
