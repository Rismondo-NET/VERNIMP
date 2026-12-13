package httpapi

import (
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type notificationChannelRequest struct {
	Name     string                     `json:"name"`
	Kind     string                     `json:"kind"`
	Settings map[string]json.RawMessage `json:"settings"`
	Secrets  map[string]secretField     `json:"secrets"`
}

func (r notificationChannelRequest) input() notify.ChannelInput {
	secrets := make(map[string]vault.Secret, len(r.Secrets))
	for field, secret := range r.Secrets {
		secrets[field] = secret.value
	}
	return notify.ChannelInput{Name: r.Name, Kind: r.Kind, Settings: r.Settings, Secrets: secrets}
}
