# `ash_jwt`

JWT bearer-token authentication plug for Ash apps. The escape hatch
when mTLS isn't an option (managed API gateway, serverless platform,
cloud LB that strips the cert, developer's laptop).

## Wiring

```elixir
plug AshJwt.Plug,
  signer: {:rs256, {:file, "/etc/secrets/jwt-pub.pem"}},
  validate: [
    iss: "https://issuer.example",
    aud: "soot-devices",
    tenant_id: &is_binary/1
  ]
```

A successful request lands an `AshJwt.Actor` struct on
`conn.assigns.actor` (change the key with `assign_as:`). The library
does not depend on Ash and does not call `Ash.PlugHelpers.set_actor/2`;
pass the assign on as the actor yourself.

## Where the key comes from

Options given to the `plug` macro are evaluated when the router is
compiled, so `:signer` is a description of where the key lives, not
the key. It is resolved on the first request that carries a token and
then cached for the life of the node (`AshJwt.Signer`):

| `:signer`                                   | key                                          |
|---------------------------------------------|----------------------------------------------|
| `{alg, {:file, path}}`                      | contents of the file, read on the node       |
| `{alg, {:system, "VAR"}}`                   | value of the environment variable            |
| `{alg, {Mod, :fun, args}}` / `{alg, &Mod.fun/0}` | binary returned by the function         |
| `{alg, binary}`                             | the secret (`:hs*`) or PEM text itself       |
| `{Mod, :fun, args}` / `&Mod.fun/0`          | function returns `{alg, source}` or a `Joken.Signer` |
| a `Joken.Signer`                            | used as is                                   |

`alg` is `:hs256`/`:hs384`/`:hs512` (the material is the shared
secret, byte for byte) or `:rs*`/`:es*`/`:ps*` (the material is the
PEM **public** key). Write functions as MFA tuples or remote captures;
Plug cannot compile an anonymous `fn` into a router.

If the key cannot be loaded (missing file, unset variable, empty
secret, bad PEM) the request raises `ArgumentError`, nothing is cached
and the next request tries again. To fail at boot instead, resolve the
same spec in your application's `start/2`:

```elixir
AshJwt.Signer.resolve!({:rs256, {:file, "/etc/secrets/jwt-pub.pem"}})
```

A replaced key is picked up when the node restarts (or after
`AshJwt.Signer.clear_cache/0`); there is no live rotation.

The actor is a different struct from `ash_pki`'s mTLS actor. Code that
only reads `actor.tenant_id` works with either; code that pattern
matches on the mTLS struct (such as `SootTelemetry.Plug.Ingest`) does
not accept an `AshJwt.Actor`.

## Verifier

`AshJwt.Verifier.signer/2` builds a `Joken.Signer` immediately, from a
key that is already at hand (tests, scripts, code that verifies tokens
outside the plug):

| algorithm                        | second arg                     |
|----------------------------------|--------------------------------|
| `:hs256` / `:hs384` / `:hs512`   | shared secret (binary)         |
| `:rs256` / `:rs384` / `:rs512`   | PEM string or path to PEM file |
| `:es256` / `:es384` / `:es512`   | PEM string or path to PEM file |
| `:ps256` / `:ps384` / `:ps512`   | PEM string or path to PEM file |

`AshJwt.Verifier.verify/3` is a pure function: returns `{:ok, claims}` or
`{:error, reason}`. Useful in tests and in code that needs to verify a
token outside the plug pipeline.

`validate` is a keyword list (or map) of `claim => expected` where
`expected` is:

- a literal: equality, or membership when the claim itself is a list
  (multi-valued `aud`);
- a list: the claim, or any member of a list-valued claim, must be in it;
- `nil`: the claim must be absent;
- a unary predicate (`&is_binary/1`), called with `nil` when the claim
  is absent.

Two keys in the same list are options rather than claim names:

- `leeway:` sets the clock-skew tolerance for `exp` / `nbf` in seconds
  (default 30).
- `require_exp:` (default `true`) rejects a token that has no `exp`
  claim, because such a token never expires. Set `require_exp: false`
  only for an issuer that deliberately mints non-expiring tokens; an
  `exp` that is present is still enforced.

`nbf` is checked when present. A JSON `null` claim value is treated as
an absent claim.

## Failure modes

| status | error code         | when                                              |
|--------|--------------------|---------------------------------------------------|
| 401    | `missing_token`    | no `Authorization: Bearer …` header               |
| 401    | `bad_signature`    | signature doesn't verify, or token is malformed   |
| 401    | `expired`          | `exp` is in the past                              |
| 401    | `not_yet_valid`    | `nbf` is in the future                            |
| 403    | `claim_mismatch`   | a claim in `validate` didn't match, `exp` is missing, or `exp` / `nbf` is not a number (claim name in body) |

`:on_failure` controls what happens:

- `:halt_with_401` (default) — the table above.
- `:assign_only` — assigns `:ash_jwt_error` and continues; useful for
  endpoints that allow anonymous access but want to short-circuit later.
- `{:halt_with, fn conn, reason -> conn end}` — operator-supplied
  handler.

## What this isn't

- Not an OIDC client. Token issuance is the operator's IdP.
- Not a refresh-token mechanism — verification only.
- Not a JWKS fetcher. The signer is configured statically; a JWKS-aware
  signer is a follow-up.

## Development

```sh
mix test
```

CI (`.github/workflows/elixir.yml`) runs `deps.unlock --check-unused`,
`deps.audit`, `format --check-formatted`, `compile --warnings-as-errors`,
`credo --strict`, `sobelow`, `test` and `dialyzer` on Elixir 1.20.5 /
OTP 29.1.3.
