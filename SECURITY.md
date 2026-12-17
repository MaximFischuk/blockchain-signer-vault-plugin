# Private key security

The plugin generates private keys inside the Vault plugin process and signs
without returning private key material through its API. These protections
reduce exposure; they do not make the plugin a hardware security module or
protect keys from an attacker who controls the Vault or plugin process.

## Generation and storage

Key creation uses cryptographic random sources for secp256k1, Ed25519, and
P-256. It rejects unsupported curves and checks for an existing ID before
storing a key. See [key creation](vault/operations/keys/create_key.go).

Keys are stored through Vault's logical storage under `private-keys/`. The
backend marks that prefix for seal wrapping; the protection provided by seal
wrapping depends on the Vault edition and seal configuration. Vault's storage
barrier and seal configuration remain responsible for protecting stored data.
See [backend configuration](backend/backend.go).

The stored value contains a version byte, a curve byte, and a 32-byte private
scalar or Ed25519 seed. This binary format avoids converting the secret to a
string or storing an expanded Ed25519 private key. It is not encryption by
itself. Reads check the record length, version, curve, and scalar validity.
Legacy JSON records are not supported. See [private key storage](vault/storage/private_key.go).

## API and signing

Key creation and read responses contain public details, not the private key.
The in-memory entity also excludes its private key field from JSON
serialization. Signing endpoints return signatures or signed payloads, and
wallet derivation returns public details. See [key responses](service/keys/responses.go),
[wallet responses](service/wallets/responses.go), and the
[key entity](vault/entities/key.go).

Signing operations decode and validate request data and, where applicable, hash
it before loading the private key. Batch signing loads the key after decoding
the inputs and retains it for the signing loop. Ethereum-specific signing
requires secp256k1. See [generic signing](vault/operations/sign/sign_hash.go)
and [Ethereum transaction signing](vault/operations/sign/sign_ethereum_transaction.go).

Wallet derivation uses the source key's 32 private bytes as an SLIP-0010 seed.
The API fixes the path to `m/44'/0'/0'/0'/{index}'` and accepts an index below
2^31. Derived private keys and chain codes are held temporarily and are not
persisted. See [wallet derivation](vault/operations/wallets/derive_wallet.go)
and [SLIP-0010 derivation](bip44/derive.go).

## Memory handling

On Linux and macOS, creation, signing, and wallet derivation use anonymous
memory mappings locked into RAM for caller-owned secret buffers. If the
mapping or memory lock fails, the operation requiring it fails. The process
needs permission and a sufficient memory-lock limit. See
[secure memory](core/securemem/securemem.go).

The plugin attempts to clear those buffers before unlocking and unmapping them.
It also clears accessible temporary key material, including expanded Ed25519
keys and private scalars, when finished. Public-key reads derive public details
from the storage-owned value without allocating another locked secret buffer.
See [memory clearing](core/memzero/memzero.go) and
[private key storage](vault/storage/private_key.go).

On Linux, exclusion of locked mappings from core dumps is best-effort. On
macOS, a successful secure-memory allocation disables BSD core dumps for the
process and future children; the previous limits are not restored.

Zeroization is best-effort. Vault storage, the Go runtime, and cryptographic
libraries can hold copies outside the locked buffers. Storage-owned values can
alias stored data and are not wiped by the plugin. Locked memory does not
protect those copies from swap, memory snapshots, or a compromised process.

Cleanup is attempted on error paths as well as successful paths. If cleanup
fails after key creation has stored a key, creation can return an error even
though the key exists. Signing cleanup errors are not reliably returned to
callers, so a successful signing response does not confirm that unmapping
succeeded.

## Operator responsibilities

Use Vault authentication and least-privilege policies to restrict key creation,
deletion, derivation, and signing. A caller allowed to sign can request
signatures without learning the private key; access to signing is therefore
sensitive. The plugin does not establish a transaction approval policy.

Protect client-to-Vault connections with appropriately configured TLS and
secure Vault's seal, storage, backups, audit logs, and host. The plugin
configures Vault's plugin TLS provider for its own connection to Vault; that
does not configure client-facing TLS. Deleting a key removes its current
storage entry but does not guarantee erasure from backups or storage snapshots.
