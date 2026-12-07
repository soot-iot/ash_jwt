defmodule AshJwt.Actor do
  @moduledoc """
  The verified JWT identity exposed to Ash policies.

  `AshJwt.Plug` builds one from a successfully verified token and makes
  it the Ash actor of the request (`Ash.PlugHelpers.get_actor/1`), so
  policies can use `actor(:subject)`, `actor(:tenant_id)` or
  `actor(:claims)`:

      policies do
        policy action_type(:read) do
          authorize_if expr(tenant_id == ^actor(:tenant_id))
        end
      end

  Fields:

    * `subject`   — the `sub` claim. Typically the device serial or user id.
    * `tenant_id` — convention: pulled from `tenant_id` (or `tid`) claim,
      or from the claim named by the plug's `:tenant_claim` option.
    * `audience`  — the `aud` claim, single value or list.
    * `issuer`    — the `iss` claim.
    * `expires_at` — DateTime parsed from `exp`; `nil` when `exp` is
      absent or not a representable timestamp.
    * `claims`    — every claim from the verified payload (raw map).
    * `token`     — the original encoded JWT (kept for upstream services
      that need to forward it).

  ## Missing-claim semantics

  Every field on the actor (except `claims` and `token`) defaults to
  `nil` if the corresponding claim is absent from the token. JWT
  semantics make "claim absent" and "claim present with JSON null"
  indistinguishable after parsing, so we do not try to surface that
  distinction.

  Apps that *require* a tenant should set the plug's `:tenant_claim`
  option, which rejects a token that does not name one. `from_claims/3`
  itself never fails on a missing claim.
  """

  defstruct [
    :subject,
    :tenant_id,
    :audience,
    :issuer,
    :expires_at,
    :claims,
    :token
  ]

  @type t :: %__MODULE__{
          subject: String.t() | nil,
          tenant_id: String.t() | integer() | nil,
          audience: String.t() | [String.t()] | nil,
          issuer: String.t() | nil,
          expires_at: DateTime.t() | nil,
          claims: map(),
          token: String.t()
        }

  @doc """
  Build an `Actor` from a verified claim map and the raw token.

  `tenant_id` is read from the `tenant_id` claim, falling back to
  `tid`. Pass `tenant_claim: "name"` to read it from that claim only.
  """
  @spec from_claims(map(), String.t(), keyword()) :: t()
  def from_claims(claims, token, opts \\ []) when is_map(claims) and is_binary(token) do
    tenant_id =
      case Keyword.get(opts, :tenant_claim) do
        nil -> claims["tenant_id"] || claims["tid"]
        claim -> claims[to_string(claim)]
      end

    %__MODULE__{
      subject: claims["sub"],
      tenant_id: tenant_id,
      audience: claims["aud"],
      issuer: claims["iss"],
      expires_at: parse_exp(claims["exp"]),
      claims: claims,
      token: token
    }
  end

  # `exp` is a NumericDate: usually an integer, occasionally a float.
  defp parse_exp(unix) when is_number(unix) do
    case DateTime.from_unix(trunc(unix)) do
      {:ok, datetime} -> datetime
      {:error, _} -> nil
    end
  end

  defp parse_exp(_), do: nil
end
