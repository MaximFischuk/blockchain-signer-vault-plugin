# Blockchain Signer Hashicorp Vault Plugin

Hashicorp Vault secrets plugin for storing blockchain signing keys and signing data without returning private key material. It uses Vault plugin multiplexing through `plugin.ServeMultiplex`.

> **Active development:** The API and storage layout may change. Review the [release notes](https://github.com/MaximFischuk/blockchain-signer-vault-plugin/releases) for breaking changes before upgrading.

Project inspired by [ConsenSys quorum-hashicorp-vault-plugin](https://github.com/ConsenSys/quorum-hashicorp-vault-plugin), which is no longer maintained.

## Supported signing

- Generic hashes, batches of hashes, and messages hashed with `sha256`, `keccak256`, `sha512`, or `sha3-256`.
- Ethereum legacy and EIP-1559 transactions.
- Ethereum EIP-712 typed data.
- Ethereum ERC-4337 UserOperations for EntryPoint versions 0.7, 0.8, and 0.9.
- zkSync EIP-712 transactions.

Ethereum signing requires a `secp256k1` key. Key generation also supports `ed25519` and `p256` for generic signing.

## Wallets

`POST /v1/signer/wallets/{id}/derive` derives public key details from an existing
source key. Supply `index`, an integer from 0 to 2147483647. The internal path
is `m/44'/0'/0'/0'/{index}'`; only the final hardened child index varies.
The source key's curve (`secp256k1`, `ed25519`, or `p256`) determines derivation.

```json
{"index":0}
```

This internal path is application-specific, not a blockchain or hardware-wallet
recommendation. Custom paths, root derivation, and chain/preset selection are
not exposed by the API. Replace the former `derivation_path` request with `index`.

The source key's 32 private bytes are used as the SLIP-0010 seed, not as the
master scalar. The derived master and chain code are held temporarily in locked
memory and erased after use. This does **not** reproduce wallets created from a
mnemonic or from the source key interpreted as a BIP-32 master key.

The response contains the source `key_id`, `curve`, resolved
`derivation_path`, and `public_key` in hex (compressed SEC1 for secp256k1,
compressed SEC1 for p256, raw 32-byte public key for ed25519). No derived key or wallet metadata is
stored. Existing `keys/{id}/sign/...` endpoints use the source key.

To sign with a derived key, use `POST /v1/signer/wallets/{id}/{index}/sign/...`.
The suffix and request body match the corresponding key signing endpoint, for
example `/wallets/ethereum-main/0/sign/hash` with `{"hash":"..."}` or
`/wallets/ethereum-main/0/sign/ethereum/transaction` with transaction fields.
All signing types above are supported. The index is in the path, not the body.
Derived private keys are held in locked memory and erased after signing; they
are not persisted.

## Key storage

Keys use a 34-byte binary value in Vault's seal-wrapped storage:

```text
version (uint8) | curve (uint8) | private scalar or seed (32 bytes)
```

Version is `1`. Curve IDs are `1` for `secp256k1`, `2` for `ed25519`, and `3`
for `p256`. Ed25519 stores its seed, not the expanded private key. Values are
written directly as bytes, without JSON or Base64; Vault's own encryption,
serialization, and storage overhead are additional.

The ID comes from the storage path. Public keys and key types are derived on
read. Metadata and creation/update timestamps are no longer stored or exposed;
key creation accepts only `id` and `curve`. Private key material is never
returned through the HTTP API.

Creation and signing use locked memory for caller-owned private key bytes and
release it after use, including error paths. Public-key reads derive details
directly from the storage-owned value without making another secret buffer.
Signing loads keys only after request validation and hashing; a batch retains
its key only for the signing loop. Creation and public-key reads return public
details only. Accessible cryptographic key material is explicitly zeroed.
Private material is never converted to strings.

Zeroization is best-effort: Go's runtime and cryptographic libraries can retain
internal copies that these wipes cannot reach. Buffers owned by Vault's storage
backend must not be overwritten because they may alias stored data. Locked
memory does not protect those copies from swap, or protect against a compromised
process or memory snapshots. Memory locking must be permitted and have a
sufficient OS/container memlock limit; operations requiring locked memory fail
if locking fails. Linux and macOS are supported. On Linux, excluding locked
pages from core dumps is best-effort. On macOS, using locked memory disables
BSD core dumps for the process and future children, and the previous limits
are not restored. If releasing locked memory fails after a key has been stored,
creation returns an error but the key may already exist.

**Breaking change:** legacy JSON key records are not supported. Back up existing
keys through your established secure process before upgrading; this version
cannot read or sign with those records. Existing entries are not automatically
converted or overwritten.

## Documentation

- Full HTTP API: [openapi.yaml](openapi.yaml)
- Ready-to-run HTTP client requests: [api.http](api.http)
- macOS Docker Compose example: [docker/docker-compose.macos.yaml](docker/docker-compose.macos.yaml)
- Linux container runtime example: [docker/docker-compose.linux.yaml](docker/docker-compose.linux.yaml)

## Requirements

- Docker, with Docker daemon running.
- Docker Compose v2, available as `docker compose`.
- [mise](https://mise.jdx.dev/) for project tasks.

## Run with Docker on macOS

Build image and start Vault:

```sh
mise run service:run --detach
```

Vault listens on `http://localhost:8200`. Default development token is `DevVaultToken`. Plugin is enabled at mount path `signer`.

Stop service:

```sh
mise run service:stop
```

Remove service and plugin volume:

```sh
mise run service:down
```

## Run with Vault Container Plugin Runtime on Linux

Linux Compose example starts Vault with Docker socket proxy, registers `runc` as a container plugin runtime, and registers image `vault-signer` as plugin `blockchain-signer-vault-plugin`.

Build image, then start stack:

```sh
mise run image
docker compose -f docker/docker-compose.linux.yaml up -d
```

Container Plugin Runtime setup currently targets Linux only. Docker daemon must be available on host.

## Deploy plugin to Vault

Build binary and SHA256 file:

```sh
docker build -t vault-signer:latest -f docker/Dockerfile .
```

Copy `/vault/plugins/blockchain-signer-vault-plugin` and `/vault/plugins/SHA256SUM` from image into Vault's configured plugin directory. Then register and enable plugin:

```sh
export VAULT_ADDR=http://127.0.0.1:8200
export VAULT_TOKEN=<vault-token>

vault plugin register \
  -sha256="$(cat /path/to/SHA256SUM)" \
  secret blockchain-signer-vault-plugin

vault secrets enable -path=signer blockchain-signer-vault-plugin
```

Vault configuration must set `plugin_directory` to directory containing binary and `SHA256SUM`.

## Requests

Set Vault connection values:

```sh
export VAULT_ADDR=http://localhost:8200
export VAULT_TOKEN=DevVaultToken
```

Create a secp256k1 key:

```sh
curl --request POST "$VAULT_ADDR/v1/signer/keys" \
  --header "X-Vault-Token: $VAULT_TOKEN" \
  --header "Content-Type: application/json" \
  --data '{"id":"ethereum-main","curve":"secp256k1"}'
```

Sign a hash:

```sh
curl --request POST "$VAULT_ADDR/v1/signer/keys/ethereum-main/sign/hash" \
  --header "X-Vault-Token: $VAULT_TOKEN" \
  --header "Content-Type: application/json" \
  --data '{"hash":"a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3"}'
```

Sign an EIP-1559 Ethereum transaction:

```sh
curl --request POST "$VAULT_ADDR/v1/signer/keys/ethereum-main/sign/ethereum/transaction" \
  --header "X-Vault-Token: $VAULT_TOKEN" \
  --header "Content-Type: application/json" \
  --data '{
    "type":"0x2",
    "nonce":"0x0",
    "to":"0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
    "value":"0xde0b6b3a7640000",
    "gas":"0x5208",
    "maxPriorityFeePerGas":"0x3b9aca00",
    "maxFeePerGas":"0x6fc23ac00",
    "chainId":"0x1"
  }'
```

See [api.http](api.http) for batch hashes, message hashing, EIP-712 typed data, ERC-4337 UserOperations, key listing, and deletion.
