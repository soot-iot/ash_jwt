# `ash_jwt`

JWT bearer-token authentication for Ash apps: a plug that verifies an
`Authorization: Bearer <token>` header and makes the verified identity
the Ash actor of the request. The escape hatch when mTLS isn't an
option (managed API gateway, serverless platform, cloud LB that strips
the cert, developer's laptop).

## Wiring

```elixir
plug AshJwt.Plug,
  signer: {:rs256, {:file, "/etc/secrets/jwt-pub.pem"}},
  validate: [
    iss: "https://issuer.example",
    aud: "soot-devices"
  ],
  tenant_claim: :tenant_id
```

On a successful request the plug:

- sets an `AshJwt.Actor` as the Ash actor
  (`Ash.PlugHelpers.set_actor/2`). AshJsonApi, AshGraphql and
  AshPhoenix read it from there; in your own code use
  `Ash.PlugHelpers.get_actor(conn)`;
- sets the Ash tenant (`Ash.PlugHelpers.set_tenant/2`) from the claim
  named by `tenant_claim:`. The claim is then mandatory (a non-empty
  string or an integer); a token without it gets a 403. Leave
  `tenant_claim:` out and no Ash tenant is set;
- assigns the same actor to `conn.assigns.ash_jwt_actor` (change the
  key with `assign_as:`; do not use `:actor`, which Ash treats as its
  deprecated actor assign and warns about).

```elixir
MyApp.Reading
|> Ash.read!(
  actor: Ash.PlugHelpers.get_actor(conn),
  tenant: Ash.PlugHelpers.get_tenant(conn)
)
```

The actor is a struct with `subject` (`sub`), `tenant_id` (the
`tenant_claim:` claim, else `tenant_id` / `tid`), `audience`, `issuer`,
`expires_at`, `claims` (the full verified claim map) and `token` (the
encoded JWT), so policies can be written against it:

```elixir
policies do
  policy action_type(:read) do
    authorize_if expr(tenant_id == ^actor(:tenant_id))
  end
end
```

Ash policies need a SAT solver in the host app (`:picosat_elixir` or
`:simple_sat`); `ash_jwt` does not bring one.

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

## Using the actor downstream

Anything that goes through Ash only needs the actor above. Plugs
written for the `ash_pki` mTLS pipeline need more than a JWT carries,
and `AshJwt.Plug` deliberately does not write to
`conn.assigns.ash_pki_actor`. What those plugs read today:

| consumer | reads | used for |
|----------|-------|----------|
| `SootTelemetry.Plug.Ingest` | `conn.assigns.ash_pki_actor`, matched as `%AshPki.Plug.MTLS.Actor{}` | gate (401 `mtls_required` otherwise) |
| | `actor.certificate_id` (UUID) | ingest-session key, per-device rate-limit key |
| | `actor.fingerprint` | `device_id` column of written rows |
| | `actor.san` (URI SAN `device://<tenant>/devices/<serial>`) | tenant of the rows and the per-tenant rate limit |
| `SootCore.Plug.MTLS.Resolver`, `SootCore.Plug.Enroll` | same assign and struct, `actor.certificate_id` | device lookup by certificate |

What an `AshJwt.Actor` can supply instead:

| need | from a JWT |
|------|------------|
| stable device identity (string) | `actor.subject` |
| tenant | `actor.tenant_id` |
| certificate id (UUID) | nothing; a token has no certificate |

So a downstream plug can accept either actor only if it asks for
"device identity + tenant" rather than for a certificate, and stores
the session key as a string. Until `soot_telemetry` does that, JWT
authentication covers Ash actions and your own plugs, not the
telemetry ingest endpoint.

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
| 403    | `claim_mismatch`   | a claim in `validate` didn't match, `exp` is missing, `exp` / `nbf` is not a number, or the `tenant_claim:` claim is missing (claim name in body) |

`:on_failure` controls what happens:

- `:halt_with_401` (default) — the table above.
- `:assign_only` — assigns `:ash_jwt_error` and continues without an
  actor or tenant; useful for endpoints that allow anonymous access but
  want to short-circuit later.
- `{:halt_with, fn conn, reason -> conn end}` — operator-supplied
  handler.

## What this isn't

- Not an OIDC client. Token issuance is the operator's IdP.
- Not a refresh-token mechanism — verification only.
- Not a JWKS fetcher and no live key rotation. One key per plug,
  loaded once per node.

## Development

```sh
mix test
```

CI (`.github/workflows/elixir.yml`) runs `deps.unlock --check-unused`,
`deps.audit`, `format --check-formatted`, `compile --warnings-as-errors`,
`credo --strict`, `sobelow`, `test` and `dialyzer` on Elixir 1.20.5 /
OTP 29.1.3.
