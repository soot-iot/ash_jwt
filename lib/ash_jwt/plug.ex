defmodule AshJwt.Plug do
  @moduledoc """
  Plug that authenticates requests via a JWT bearer token and makes the
  verified identity the Ash actor of the request.

  On success the plug

    * sets an `AshJwt.Actor` as the Ash actor with
      `Ash.PlugHelpers.set_actor/2`, so `Ash.PlugHelpers.get_actor/1`,
      AshJsonApi, AshGraphql and AshPhoenix pick it up;
    * sets the Ash tenant with `Ash.PlugHelpers.set_tenant/2` when
      `:tenant_claim` is configured;
    * assigns the same actor to `conn.assigns.ash_jwt_actor` for plugs
      that do not go through Ash.

  On failure neither is set.

  ## Wiring

      plug AshJwt.Plug,
        signer: {:rs256, {:file, "/etc/secrets/jwt-pub.pem"}},
        validate: [
          iss: "https://issuer.example",
          aud: "soot-devices"
        ],
        tenant_claim: :tenant_id

  then, in a controller or a later plug:

      MyApp.Reading
      |> Ash.read!(
        actor: Ash.PlugHelpers.get_actor(conn),
        tenant: Ash.PlugHelpers.get_tenant(conn)
      )

  ## Options

    * `:signer` — required. Where the verification key comes from:
      `{alg, {:file, path}}`, `{alg, {:system, "VAR"}}`,
      `{alg, {mod, fun, args}}`, `{mod, fun, args}`, a zero-arity
      function, or a ready `Joken.Signer`. The key is loaded on the
      first request that carries a token, not when the router is
      compiled, and cached; see `AshJwt.Signer`. A key that cannot be
      loaded raises `ArgumentError` on the request.
    * `:validate` — keyword list of claim → expected; see
      `AshJwt.Verifier.verify/3` for the matcher rules. Also carries
      `leeway:` (seconds, default 30) and `require_exp:` (default
      `true`; a token without `exp` is rejected).
    * `:tenant_claim` — name of the claim that carries the tenant
      (atom or string). When set, the claim must be a non-empty string
      or an integer; it becomes `actor.tenant_id` and the Ash tenant
      (`Ash.PlugHelpers.set_tenant/2`), and a token without it is
      rejected as a `claim_mismatch`. When unset (default) no Ash
      tenant is set and `actor.tenant_id` is read from `tenant_id` /
      `tid` if present.
    * `:assign_as` — atom under `conn.assigns` that also receives the
      actor. Defaults to `:ash_jwt_actor`. Avoid `:actor`: Ash treats
      `conn.assigns.actor` as its deprecated actor location and logs a
      warning on every `Ash.PlugHelpers.get_actor/1`.
    * `:on_failure` — `:halt_with_401` (default), `:assign_only`, or
      `{:halt_with, fn conn, reason -> conn end}`.
    * `:scheme` — auth header scheme, matched case-insensitively.
      Defaults to `"Bearer"`.

  ## Failure modes

  The status / error code table is the same one published in `README.md`.
  Update both together if the wire surface changes.

    * `401` with `error: "missing_token"` when there's no Authorization header.
    * `401` with `error: "bad_signature"` when the signature is wrong
      or the token is structurally malformed.
    * `401` with `error: "expired"` / `"not_yet_valid"` for time-claim issues.
    * `403` with `error: "claim_mismatch"` and `claim:` field when a
      configured claim didn't match, `exp` is missing, `exp` / `nbf`
      is not a number, or the `:tenant_claim` claim is missing.
  """

  @behaviour Plug
  import Plug.Conn

  alias AshJwt.{Actor, Signer, Verifier}

  @impl true
  def init(opts) do
    validate_signer!(Keyword.get(opts, :signer))
    validate_tenant_claim!(Keyword.get(opts, :tenant_claim))
    validate_assign_as!(Keyword.get(opts, :assign_as))
    validate_on_failure!(Keyword.get(opts, :on_failure))

    Keyword.merge(
      [
        validate: [],
        assign_as: :ash_jwt_actor,
        tenant_claim: nil,
        on_failure: :halt_with_401,
        scheme: "Bearer"
      ],
      # An option given as nil means "use the default".
      Keyword.reject(opts, fn {_key, value} -> is_nil(value) end)
    )
  end

  defp validate_signer!(nil) do
    raise ArgumentError, "AshJwt.Plug requires `:signer` (see AshJwt.Signer for the forms)"
  end

  defp validate_signer!(spec), do: Signer.validate!(spec)

  defp validate_tenant_claim!(claim) when is_atom(claim) or is_binary(claim), do: :ok

  defp validate_tenant_claim!(other) do
    raise ArgumentError, "AshJwt.Plug `:tenant_claim` invalid: #{inspect(other)}"
  end

  defp validate_assign_as!(key) when is_atom(key), do: :ok

  defp validate_assign_as!(other) do
    raise ArgumentError, "AshJwt.Plug `:assign_as` invalid: #{inspect(other)}"
  end

  defp validate_on_failure!(mode) when mode in [nil, :halt_with_401, :assign_only], do: :ok
  defp validate_on_failure!({:halt_with, fun}) when is_function(fun, 2), do: :ok

  defp validate_on_failure!(other) do
    raise ArgumentError, "AshJwt.Plug `:on_failure` invalid: #{inspect(other)}"
  end

  @impl true
  def call(conn, opts) do
    with {:ok, token} <- read_token(conn, opts[:scheme]),
         signer = Signer.resolve!(opts[:signer]),
         {:ok, claims} <- Verifier.verify(token, signer, opts[:validate]),
         actor = Actor.from_claims(claims, token, tenant_claim: opts[:tenant_claim]),
         :ok <- check_tenant(actor, opts[:tenant_claim]) do
      conn
      |> assign(opts[:assign_as], actor)
      |> Ash.PlugHelpers.set_actor(actor)
      |> put_tenant(actor, opts[:tenant_claim])
    else
      {:error, reason} -> handle_failure(conn, reason, opts)
    end
  end

  # With `:tenant_claim` configured the token must name a tenant; a
  # request must never reach Ash with the tenant silently unset.
  defp check_tenant(_actor, nil), do: :ok
  defp check_tenant(%Actor{tenant_id: tenant}, _) when is_binary(tenant) and tenant != "", do: :ok
  defp check_tenant(%Actor{tenant_id: tenant}, _) when is_integer(tenant), do: :ok
  defp check_tenant(_actor, claim), do: {:error, {:claim_mismatch, claim}}

  defp put_tenant(conn, _actor, nil), do: conn

  defp put_tenant(conn, %Actor{tenant_id: tenant}, _),
    do: Ash.PlugHelpers.set_tenant(conn, tenant)

  defp read_token(conn, scheme) do
    case get_req_header(conn, "authorization") do
      [header | _] -> parse_header(header, scheme)
      _ -> {:error, :missing_token}
    end
  end

  defp parse_header(header, scheme) do
    # Auth scheme names are case-insensitive (RFC 9110 §11.1).
    with [given, token] when token != "" <- String.split(header, " ", parts: 2),
         true <- String.downcase(given) == String.downcase(scheme) do
      {:ok, token}
    else
      _ -> {:error, :missing_token}
    end
  end

  defp handle_failure(conn, reason, opts) do
    case opts[:on_failure] do
      :assign_only ->
        assign(conn, :ash_jwt_error, reason)

      {:halt_with, fun} when is_function(fun, 2) ->
        fun.(conn, reason)

      :halt_with_401 ->
        {status, code, extras} = response_for(reason)

        body = Jason.encode!(Map.merge(%{error: code}, extras))

        conn
        |> put_resp_content_type("application/json")
        |> send_resp(status, body)
        |> halt()
    end
  end

  @doc false
  def response_for(:missing_token), do: {401, "missing_token", %{}}
  def response_for(:bad_signature), do: {401, "bad_signature", %{}}
  def response_for(:expired), do: {401, "expired", %{}}
  def response_for(:not_yet_valid), do: {401, "not_yet_valid", %{}}

  def response_for({:claim_mismatch, name}),
    do: {403, "claim_mismatch", %{claim: to_string(name)}}

  def response_for({:joken_error, _}), do: {401, "bad_signature", %{}}
  def response_for(_), do: {401, "bad_signature", %{}}
end
