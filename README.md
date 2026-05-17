# opaque-login

A small, self-contained demo of **OPAQUE** — an asymmetric password-authenticated
key exchange (aPAKE), standardized as [RFC 9807][rfc]. It shows a real login
round-trip where **the password never leaves the browser**: the server only ever
sees blinded values and MACs, and stores an envelope it cannot open without the
user's password.

- **Client** — a hand-rolled OPAQUE client in TypeScript, built directly on
  [`@noble/curves`][noble] (no OPAQUE library). Vanilla TS + [Vite][vite], no
  framework.
- **Server** — a minimal Go server on [`bytemare/opaque`][bytemare]. In-memory
  storage, no database. It serves the built web client from an embedded
  filesystem, so the whole demo ships as a single binary.

Ciphersuite: **P256-SHA256** OPRF/AKE, HKDF-SHA-256, HMAC-SHA-256, SHA-256,
Argon2id KSF. The TypeScript client is wire-compatible with the `bytemare/opaque`
Go server.

## Why OPAQUE?

With ordinary password login, the server receives the password (even if only to
hash it). OPAQUE is an *asymmetric PAKE*: client and server run a protocol whose
inputs are the password (client) and a stored record (server), and whose output
is a shared session key — **without the password, or anything that reveals it,
ever crossing the wire**. A compromised server learns no passwords, and there is
nothing to phish from the network.

## The four messages

```
Registration                                 Login
------------                                 -----
client                server                 client                server
  | -- blinded pw -->    |                      | ------ KE1 ------>   |
  | <-- eval + pubkey -- |                      | <----- KE2 -------   |   (verify server)
  | --- reg record -->   |  (stored)            | ------ KE3 ------>   |   (verify client)
                                                          authenticated
```

- **register/init** — the client blinds its password (an OPRF); the server
  evaluates it and returns its public key. The server never sees the password.
- **register/finalize** — the client builds a *registration record* (an envelope
  sealed with a key derived from the password) and uploads it for storage.
- **login/init (KE1 → KE2)** — the client sends KE1; the server replies with KE2.
  The client verifies the server's MAC.
- **login/verify (KE3)** — the client sends KE3; the server verifies the client's
  MAC. Both sides now share a session key.

Open the page, register, then log in, and the protocol log shows each message and
its size crossing the wire.

## Run it

Single binary (serves UI + API on <http://localhost:8080>):

```sh
make install   # one-time: install client deps
make run       # build client + binary, then run
```

Or for development with hot-reload (Vite on :5173 proxying the API to :8080):

```sh
make install
make dev
```

Requirements: Go 1.26+ and Node 20+.

## Layout

```
client/                 vanilla TS + Vite web client
  src/opaque.ts          OPAQUE client (RFC 9807) over @noble/curves
  src/api.ts             fetch wrappers for the four endpoints
  src/main.ts            UI + protocol log
server/                 Go API + embedded web client
  main.go                four HTTP handlers, in-memory stores, static embed
  opaque/opaque.go       OPAQUE configuration + server key material
```

## Notes & non-goals

This is a teaching demo, deliberately stripped to the protocol. It uses
**in-memory** user and session stores (everything resets on restart) and
**deterministic dev keys** when no key material is supplied. A real deployment
would add: persistent storage, real random server key material, rate limiting,
account-verification, transport over HTTPS, and session/token issuance after a
successful login.

One detail worth highlighting: `login/init` answers unknown emails with a
*fake record*, so the response is indistinguishable from a real account — login
simply fails the MAC check later, exactly as a wrong password does. That is
OPAQUE's built-in **account-enumeration resistance**.

> ⚠️ The client `CONTEXT` (`client/src/opaque.ts`) and the server `contextString`
> (`server/opaque/opaque.go`) must be byte-for-byte identical, or the AKE
> transcript differs and every login fails the MAC check.

## License

Apache-2.0. See [LICENSE](LICENSE).

[rfc]: https://www.rfc-editor.org/rfc/rfc9807.html
[noble]: https://github.com/paulmillr/noble-curves
[bytemare]: https://github.com/bytemare/opaque
[vite]: https://vitejs.dev
