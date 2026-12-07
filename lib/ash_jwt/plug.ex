defmodule AshJwt.Plug do
  @moduledoc """
  Plug that authenticates requests via a JWT bearer token.

  ## Wiring

      plug AshJwt.Plug,
        signer: {:rs256, {:file, "/etc/secrets/jwt-pub.pem"}},
        validate: [
          iss: "https://issuer.example",
          aud: "soot-devices",
          tenant_id: &is_binary/1
        ]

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
    * `:assign_as` — atom under `conn.assigns`. Defaults to `:actor`.
      Set to `:ash_pki_actor` to write into the assign an `ash_pki`
      mTLS pipeline uses; the struct is still an `AshJwt.Actor`.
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
      configured claim didn't match, `exp` is missing, or `exp` /
      `nbf` is not a number.
  """

  @behaviour Plug
  import Plug.Conn

  alias AshJwt.{Actor, Signer, Verifier}

  @impl true
  def init(opts) do
    case Keyword.fetch(opts, :signer) do
      {:ok, spec} when not is_nil(spec) ->
        Signer.validate!(spec)

      _ ->
        raise ArgumentError, "AshJwt.Plug requires `:signer` (see AshJwt.Signer for the forms)"
    end

    case Keyword.get(opts, :on_failure) do
      nil -> :ok
      :halt_with_401 -> :ok
      :assign_only -> :ok
      {:halt_with, fun} when is_function(fun, 2) -> :ok
      other -> raise ArgumentError, "AshJwt.Plug `:on_failure` invalid: #{inspect(other)}"
    end

    Keyword.merge(
      [
        validate: [],
        assign_as: :actor,
        on_failure: :halt_with_401,
        scheme: "Bearer"
      ],
      opts
    )
  end

  @impl true
  def call(conn, opts) do
    with {:ok, token} <- read_token(conn, opts[:scheme]),
         signer = Signer.resolve!(opts[:signer]),
         {:ok, claims} <- Verifier.verify(token, signer, opts[:validate]) do
      actor = Actor.from_claims(claims, token)
      assign(conn, opts[:assign_as], actor)
    else
      {:error, reason} -> handle_failure(conn, reason, opts)
    end
  end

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
