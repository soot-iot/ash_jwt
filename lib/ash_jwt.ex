defmodule AshJwt do
  @moduledoc """
  JWT bearer-token authentication for Ash apps.

  An alternative to mTLS for environments where the operator cannot
  terminate mTLS — typically a serverless platform, a managed-API
  gateway, or a developer's laptop. The wire surface is the standard
  `Authorization: Bearer <token>` header.

  ## Surface

    * `AshJwt.Plug` — the plug. Verifies the token's signature against a
      configured key, validates `exp`/`nbf` and the operator-specified
      claims, then sets an `AshJwt.Actor` as the Ash actor
      (`Ash.PlugHelpers.set_actor/2`) and, with `:tenant_claim`, the
      Ash tenant.
    * `AshJwt.Actor` — what policies see. Carries the verified `subject`,
      `tenant_id`, `claims`, and the encoded token.
    * `AshJwt.Signer` — resolves the verification key at request time
      from a file, an environment variable or a function, and caches it.
    * `AshJwt.Verifier` — pure verification functions wrapping `Joken`.
      Useful in tests and in code that needs to verify a token outside
      the plug pipeline.

  ## Wiring

      plug AshJwt.Plug,
        signer: {:rs256, {:file, "/etc/secrets/jwt-pub.pem"}},
        validate: [
          iss: "https://issuer.example",
          aud: "soot-devices"
        ],
        tenant_claim: :tenant_id

  ## Relation to the mTLS plug

  `AshJwt.Actor` is not a drop-in for `AshPki.Plug.MTLS.Actor`. Ash
  policies written against `actor(:tenant_id)` or `actor(:subject)`
  work with it; plugs that pattern match the mTLS struct or need a
  certificate id do not. The README section "Using the actor
  downstream" lists what such a plug needs and what a JWT can supply.
  """
end
