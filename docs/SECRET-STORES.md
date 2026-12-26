# Prepare OpenBao or HashiCorp Vault for VERNIMP

For the person who runs the secret store. VERNIMP can read the credential of a DNS provider or a system from a secret store each time it needs it. How an administrator uses this in the console is in the [runbook](RUNBOOK.md#keep-credentials-in-a-secret-store).

VERNIMP needs a KV version 2 engine and the AppRole auth method at its default path `approle`. The commands are for OpenBao. For HashiCorp Vault write `vault` instead of `bao`.

## Allow VERNIMP to read, and nothing else

This policy lets VERNIMP read the secrets below `network/` in the engine `secret`. Name only paths that VERNIMP needs. The `data/` in the path belongs to the policy, not to the path you enter in VERNIMP.

```sh
bao policy write vernimp-read - <<'POLICY'
path "secret/data/network/*" {
  capabilities = ["read"]
}
POLICY
```

VERNIMP needs no right to list, write or read metadata. It ends its own token after each read with `auth/token/revoke-self`, which the `default` policy of both products allows. If you removed that, the token ends by its lifetime.

## Create the AppRole in four commands

```sh
bao auth enable approle
bao write auth/approle/role/vernimp token_policies=vernimp-read token_ttl=2m token_max_ttl=5m
bao read auth/approle/role/vernimp/role-id
bao write -f auth/approle/role/vernimp/secret-id
```

Skip the first one if AppRole is already enabled. Give the role ID and the secret ID to the VERNIMP administrator over a way you trust with a password.

- **Uses of the secret ID**: VERNIMP signs in for every read, so do not limit `secret_id_num_uses`.
- **Lifetime of the secret ID**: if you set `secret_id_ttl`, somebody has to enter a new secret ID in VERNIMP before the old one ends. VERNIMP does not renew it.
- **Uses of the token**: if you set `token_num_uses`, allow at least 3.
- **Where it may come from**: `secret_id_bound_cidrs` and `token_bound_cidrs` can limit both to the address of the VERNIMP server.
- **Tenants**: give each VERNIMP tenant its own AppRole and policy. A store in VERNIMP belongs to one tenant.

## Put a credential in the store

One secret holds the fields of one credential. The names are free, because VERNIMP asks which field belongs to which part.

```sh
bao kv put -mount=secret network/firewall token=-
```

With `token=-` the value is read from the standard input, so it does not get into the history of the shell. In VERNIMP the mount is `secret`, the path is `network/firewall` and the field is `token`. A value has to be text or a number. VERNIMP removes a line end after it.

## What the administrator of VERNIMP needs from you

- The address with its port, for example `https://bao.example.test:8200`. Only HTTPS works.
- The CA certificate in PEM format if the store uses a private CA.
- The namespace, if you use namespaces.
- The role ID and the secret ID.
- A firewall rule from the VERNIMP server to that address.

## Change a credential

1. Create the new credential on the system or at the DNS provider while the old one still works.
2. Write it to the same path as a new version.
3. Remove the old one after the next successful use. **Test…** on the DNS provider or **How VERNIMP reaches it → Test connection…** on the system in VERNIMP uses it at once.

VERNIMP reads the newest version at every use. If the old credential stops first, the system refuses it once and VERNIMP stops using it. It looks every five minutes whether the store has a newer version, and then goes on with that one by itself. Deliveries that stopped because of the refusal continue too, and so does an order that its DNS provider refused. A paused certificate goes on when you resume it. If the outcome of an order is unknown or it stopped for another reason, open the certificate and choose **Retry issuing**.

## If the store locks the role

OpenBao and Vault lock an AppRole for about 15 minutes after five refused sign-ins. Then they also refuse the right secret ID, with "permission denied". After one refusal VERNIMP itself waits 20 minutes before it signs in again, so it does not lock the role. Several wrong entries by hand can.

Wait, or unlock the role. The mount accessor of `approle/` is in the first list.

```sh
bao auth list
bao write -f sys/locked-users/<mount accessor>/unlock/<role id>
```

Then choose **Test…** at the store in VERNIMP. What waits for the store goes on after that.

## Take the access away

`bao write auth/approle/role/vernimp/secret-id-accessor/destroy secret_id_accessor=…` ends one secret ID, `bao delete auth/approle/role/vernimp` the whole role. From then on every use fails because the store refuses the sign-in, and renewals and deliveries that need the credential wait. VERNIMP keeps no copy of the value.
