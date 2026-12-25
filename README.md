# rattls

A minimal TLS 1.3 client written in the Rattle Rust dialect: the
RFC 8446 handshake carried by pure cryptographic primitives, with no
external TLS stack. Extracted from the
[nautilus_trader-rattle](https://github.com/ecJon) workspace, where it
is consumed as the `tls/` submodule; upstream there it replaces the
rustls/aws-lc provider of nautilus_trader's `network` TLS.

## Scope

- One cipher suite: `TLS_AES_128_GCM_SHA256`; one key exchange: x25519.
- Server-certificate verification (RSA-PSS / PKCS#1 and ECDSA P-256)
  with hostname match and caller-provided PEM trust anchors.
- Per-epoch record protection with sequence-number resets at every key
  change; CCS and unprompted NewSessionTicket records handled.
- Out of scope: session tickets, key updates, client authentication.

## Layout

| Module | Contents |
|---|---|
| `src/aes.rs` | AES-128 block cipher (FIPS 197) |
| `src/gcm.rs` | GCM mode: GHASH, counter encryption, tag check |
| `src/x25519.rt` | RFC 7748 scalar multiplication |
| `src/p256.rs` | NIST P-256 point arithmetic + ECDSA verification |
| `src/bigint.rs` | big-integer arithmetic (modmul, modexp) backing RSA |
| `src/hkdf.rs` | HKDF-SHA256 (RFC 5869) and the TLS 1.3 key schedule |
| `src/certificate.rs` | X.509 DER reader, SPKI parsing, hostname match, trust-anchor pinning |
| `src/handshake.rt` | RFC 8446 handshake state machine and record protection |
| `src/client.rt` | one TLS session over a `TcpStream`: connect, handshake, encrypted app records |
| `src/resolve.rt` | IPv4 literal parsing for the connect path |
| `src/tests.rs` | RFC 8448-pinned gold-vector tests, one assert-only fn per layer |
| `src/e2e_tests.rt` | live end-to-end test against `openssl s_server -www` (skips offline) |

## Dependencies and build

`BUILD.bazel` declares workspace-absolute labels, so the crate builds
inside a Rattle Bazel workspace that provides:

- `//cryptography:cryptography` — SHA-256, HMAC, SHA-1, base64
  (the only sibling dependency; kept intentionally minimal so the
  crate can stand alone),
- `@rattle//library/std` — the Rattle standard library.

Inside nautilus_trader-rattle both are provided by the parent
workspace and the crate is attached as the `tls/` git submodule; the
`//cryptography` label then resolves against the parent root.

```sh
bazel test //:tls_test
```

The e2e test starts a detached `openssl s_server -www` and runs a real
handshake plus an HTTP/1.0 GET expecting `HTTP/1.0 200 ok`; it skips
itself when openssl is unavailable or the sandbox blocks the listener.
