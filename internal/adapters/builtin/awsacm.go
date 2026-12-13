package builtin

import (
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/awsacm"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerPersistent(awsacm.Type, func(db *store.DB) adapters.Adapter {
		return awsacm.New(store.ACMSlots{DB: db})
	})
}
