# DNS-01 webhook

Use the provider **HTTPS webhook (your own endpoint)** when VERNIMP has no provider for your DNS service. You run a small HTTPS endpoint that changes the TXT records there. VERNIMP sends it three kinds of requests and starts no program or script itself.

First check the [list of DNS providers](DNS-PROVIDERS.md). If your DNS service supports signed dynamic updates, the RFC 2136 provider needs no endpoint. If you can only create one CNAME, use acme-dns.

## Settings

| Field | Value |
|---|---|
| Webhook URL | An `https://` URL without user name, query or fragment. A path is allowed. A slash at its end is removed. |
| HTTPS CA certificates (PEM) | Leave blank to use system trust. Pasted certificates replace system trust for this endpoint. |
| Signing secret | At least 32 characters. It is stored encrypted and never shown again. |

Staging and production profiles need an endpoint with a public address. Private addresses work in lab profiles only. The URL of a profile cannot change when you replace the secret. Create another profile for another endpoint.

## Request

Every request is a `POST` to the webhook URL with `Content-Type: application/json`:

```json
{
  "version": 1,
  "action": "add",
  "zone": "example.test",
  "name": "_acme-challenge.shop.example.test",
  "type": "TXT",
  "value": "k3Jp0s2VtXh1ExampleExampleExampleExample000",
  "ttl": 60
}
```

- `zone` is the zone of the VERNIMP DNS profile. Your DNS service may hold the name in a zone above or below it.
- `name` is the full name in lower case without a final dot. Its first label is always `_acme-challenge`.
- `value` has 1 to 255 characters from `A-Z`, `a-z`, `0-9`, `-` and `_`. It is case-sensitive. `list` has no `value`.
- `ttl` is sent with `add`. Use the lowest TTL your service accepts if it is higher.

## Actions

| Action | What the endpoint does | Answer |
|---|---|---|
| `list` | Read all TXT values at `name` from the DNS service. | `200` with `{"values": ["..."]}`. Return an empty list if there are none. |
| `add` | Add `value` to the TXT values at `name`. Keep all other values. Change nothing if the value exists. | Any `2xx` |
| `remove` | Remove only `value`. Keep all other values. Change nothing if it does not exist. | Any `2xx` |

`list` must show the state of the DNS service and not a memory of earlier requests. VERNIMP reads it before each change to avoid duplicates and after each change to confirm it. A `2xx` answer alone does not count as success.

A wildcard and its base name need two values at the same name. An endpoint that keeps one value per name breaks such certificates.

Repeat requests are normal. If an answer is lost, VERNIMP lists the values and repeats the change only if it is missing.

## Errors

| Status | VERNIMP |
|---|---|
| `401`, `403` | Marks the credential as rejected. Correct the secret in the profile. |
| `429` | Waits for the time in `Retry-After`. |
| `408`, `5xx`, no answer | Reads the values and tries again later. |
| Other `4xx` | Reads the values once, then reports the change as refused. |

Redirects are not followed. Answers over 1 MiB are refused. VERNIMP does not log or show the answer body.

## Check the signature

Each request carries two headers:

- `X-Vernimp-Timestamp`: seconds since 1970-01-01 UTC
- `X-Vernimp-Signature`: `sha256=` followed by the hexadecimal HMAC-SHA256 of the timestamp, a dot and the unchanged request body, with the signing secret as the key

Before you read the body:

1. Reject a timestamp that differs from your clock by more than five minutes.
2. Calculate the HMAC over the bytes you received and compare it in constant time. Answer `401` if it differs.

```python
import hashlib, hmac, time

def valid(secret: bytes, timestamp: str, signature: str, body: bytes) -> bool:
    if not timestamp.isdigit() or abs(time.time() - int(timestamp)) > 300:
        return False
    expected = "sha256=" + hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)
```

## Limit what the endpoint can do

- Accept only names that start with `_acme-challenge.` in the zones you expect, and only the type `TXT`.
- Pass `name` and `value` to the DNS service as data. Do not build a shell command from them.
- Give the endpoint a DNS credential that can change the validation zones only.

After saving the profile, open **Settings → DNS providers**. Choose **Test…** on the provider, check the zone and choose **Run the test**. The test adds a value, confirms it and removes it.
