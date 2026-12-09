# Changelog

All notable changes to `ash_jwt` are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project adheres to semantic versioning.

## [Unreleased]

### Dependencies
- `ash ~> 3.40` (3.40.1 fixes CVE-2026-118894 and CVE-2026-141127, which
  affect 3.39).

### Added
- Ash integration: `AshJwt.Plug` sets the verified `AshJwt.Actor` as
  the Ash actor (`Ash.PlugHelpers.set_actor/2`). `:ash` is a
  dependency again.
- `AshJwt.Plug` option `:tenant_claim`: the named claim becomes
  `actor.tenant_id` and the Ash tenant (`Ash.PlugHelpers.set_tenant/2`);
  a token without it is rejected with 403 `claim_mismatch`.
  `AshJwt.Actor.from_claims/3` takes the same option.
- README: "Using the actor downstream", listing what the `ash_pki`
  based plugs read from their actor and what a JWT can supply.
- `AshJwt.Signer`: runtime key resolution for `AshJwt.Plug`. `:signer`
  now accepts `{alg, {:file, path}}`, `{alg, {:system, var}}`,
  `{alg, {mod, fun, args}}`, `{alg, binary}`, `{mod, fun, args}` and
  zero-arity functions; the key is loaded on the first request and
  cached in `:persistent_term`. `resolve!/1` for a boot-time check,
  `clear_cache/0` to force a reload.

### Changed
- **Breaking:** the default `:assign_as` key is `:ash_jwt_actor`
  (was `:actor`). Ash treats `conn.assigns.actor` as its deprecated
  actor location and logs a warning on every lookup.
- **Breaking:** `AshJwt.Plug` rejects at init a non-atom `:assign_as`
  and a `:tenant_claim` that is not an atom or string.
- **Breaking:** `AshJwt.Verifier.verify/3` (and so `AshJwt.Plug`)
  rejects a token without an `exp` claim with
  `{:claim_mismatch, :exp}` (403). Opt out with `require_exp: false`
  in the validate list.
- **Breaking:** `AshJwt.Plug` validates at init the shape of `:signer`
  and raises on anything that is not a documented form.
- **Breaking:** `AshJwt.Verifier.signer/2` raises `ArgumentError` on an
  empty HMAC secret.
- README and moduledocs no longer wire
  `AshJwt.Verifier.signer(:rs256, path)` inside `plug`; that read the
  PEM on the build machine at compile time.
- `AshJwt.Verifier.verify/3`: JSON `null` claim values are returned as
  `nil`. They used to surface as the atom `:null`, which is truthy: a
  `"tenant_id": null` claim produced an actor with tenant `:null` and
  a `nil` ("must be absent") expectation did not match it.
- Toolchain: Elixir 1.20.5 / OTP 29.1.3 (`.tool-versions` and CI);
  `mix.exs` requires `elixir ~> 1.18`.
- Dependencies raised to `joken ~> 2.8`, `plug ~> 1.20`, `x509 ~> 0.9`,
  `ex_doc ~> 0.40`, `sobelow ~> 0.19`, `usage_rules ~> 1.3`.
- `AshJwt.Verifier.verify/3`: a literal expectation now matches a
  list-valued claim when it is one of its members (multi-valued `aud`,
  RFC 7519 §4.1.3).
- `AshJwt.Verifier.verify/3`: float `exp` / `nbf` are checked (they were
  silently skipped, so such a token never expired); a present but
  non-numeric `exp` / `nbf` is rejected with `{:claim_mismatch, _}`.
- `AshJwt.Actor.from_claims/2`: float `exp` is truncated to seconds and
  an out-of-range `exp` yields `expires_at: nil` instead of raising.
- `AshJwt.Plug`: the auth scheme is matched case-insensitively.
- `AshJwt.Verifier.verify/3`: `nil` expected now requires the claim to
  be absent instead of silently disabling the check.
- `AshJwt.Verifier.verify/3`: list-valued claims match a list
  expectation if any member appears in it.
- `AshJwt.Verifier.signer/2`: asymmetric path raises `ArgumentError`
  naming the path on a bad PEM instead of crashing inside Joken.
- `AshJwt.Verifier.signer/2`: PEM detection by `"-----BEGIN"` prefix
  instead of `File.regular?/1`.
- `AshJwt.Verifier.signer/2`: asymmetric path hands a `%{"pem" => pem}`
  key config to Joken; passing a `JOSE.JWK` struct directly never
  worked.
- `AshJwt.Plug` validates the `:on_failure` option and rejects a
  handler of the wrong arity at boot.

### Removed
- Dead `:invalid_token` reason; malformed JWTs are reported as
  `:bad_signature`, which is what Joken returns for them.
- `QUALITY-REVIEW.md` (all findings resolved).

## [0.1.0] - 2026-04-26

### Added
- Initial release: JWT bearer-token plug, verifier helpers, and
  `Actor` struct exposed to Ash policies.
