defmodule AshJwt.Verifier do
  @moduledoc """
  Pure JWT verification helpers, layered over Joken/JOSE.

  `signer/2` builds a `Joken.Signer` from a key that is at hand right
  now. Symmetric algorithms (`:hs256`/`:hs384`/`:hs512`) take a binary
  secret; asymmetric algorithms (`:rs256`/`:es256`/`:ps256`/etc.) take
  a PEM file path or PEM string for the **public** key. For a key that
  is only available on the running node, see `AshJwt.Signer`.

  `verify/3` decodes a token, verifies the signature, and validates
  every claim in `validate`. JSON `null` claim values are returned as
  `nil`. Returns `{:ok, claims}` or
  `{:error, reason}`. `reason` is one of:

    * `:bad_signature` — signature did not verify, or the token is
      structurally malformed (Joken collapses both into the same
      `:signature_error` reason at the wire layer).
    * `:expired` — `exp` is in the past.
    * `:not_yet_valid` — `nbf` is in the future.
    * `{:claim_mismatch, name}` — a configured claim didn't match, `exp`
      is absent (unless `require_exp: false`), or `exp` / `nbf` is not
      a number.
  """

  @type validate :: keyword() | map()
  @type verify_result :: {:ok, map()} | {:error, term()}

  @symmetric ~w(hs256 hs384 hs512)a
  @asymmetric ~w(rs256 rs384 rs512 es256 es384 es512 ps256 ps384 ps512)a

  @type algorithm ::
          :hs256
          | :hs384
          | :hs512
          | :rs256
          | :rs384
          | :rs512
          | :es256
          | :es384
          | :es512
          | :ps256
          | :ps384
          | :ps512

  @doc false
  @spec algorithm?(term()) :: boolean()
  def algorithm?(alg), do: alg in @symmetric or alg in @asymmetric

  @doc """
  Build a `Joken.Signer` now, from a key that is already at hand.

  For symmetric algorithms (`:hs256`/`:hs384`/`:hs512`) the second
  argument is the operator-supplied secret. For asymmetric algorithms
  it is either a PEM string or a path to a PEM file, which is read
  immediately.

  Do not call this inside the options of a `plug` macro for a key that
  lives on the deployed machine: those options are evaluated at compile
  time. Give `AshJwt.Plug` a runtime spec instead (see `AshJwt.Signer`).

  Raises `ArgumentError` for an empty secret, an unreadable file or a
  PEM that does not parse.
  """
  @spec signer(algorithm(), String.t()) :: Joken.Signer.t()
  def signer(alg, secret) when alg in @symmetric and is_binary(secret) do
    signer_from_key(alg, secret, "the given secret")
  end

  def signer(alg, "-----BEGIN" <> _ = pem) when alg in @asymmetric do
    signer_from_key(alg, pem, "the given PEM")
  end

  def signer(alg, path) when alg in @asymmetric and is_binary(path) do
    case File.read(path) do
      {:ok, contents} ->
        signer_from_key(alg, contents, inspect(path))

      {:error, reason} ->
        raise ArgumentError,
              "AshJwt.Verifier.signer/2: could not read PEM file #{inspect(path)}: #{:file.format_error(reason)}"
    end
  end

  @doc false
  # `origin` describes where the material came from, for error messages;
  # the material itself is never echoed.
  @spec signer_from_key(algorithm(), binary(), String.t()) :: Joken.Signer.t()
  def signer_from_key(alg, "", origin) when alg in @symmetric do
    raise ArgumentError, "AshJwt: the #{alg_string(alg)} secret from #{origin} is empty"
  end

  def signer_from_key(alg, secret, _origin) when alg in @symmetric and is_binary(secret) do
    Joken.Signer.create(alg_string(alg), secret)
  end

  def signer_from_key(alg, pem, origin) when alg in @asymmetric and is_binary(pem) do
    # Validate the PEM parses to a JWK before handing the bytes to Joken,
    # so a bad PEM raises an ArgumentError that names its origin rather
    # than crashing inside Joken.Signer.
    case JOSE.JWK.from_pem(pem) do
      %JOSE.JWK{kty: kty} when kty != :undefined ->
        Joken.Signer.create(alg_string(alg), %{"pem" => pem})

      _ ->
        raise ArgumentError,
              "AshJwt: could not parse a PEM-encoded key for #{alg_string(alg)} from #{origin}"
    end
  end

  defp alg_string(alg) when is_atom(alg), do: alg |> Atom.to_string() |> String.upcase()

  @doc """
  Verify `token` against `signer` and `validate`.

  Options accepted as the third argument (or keyword merged into a
  validate keyword list):

    * `:leeway` — clock skew tolerance, in seconds, applied to `exp`
      and `nbf` checks. Default `30`. Set to `0` for strict checking.
    * `:require_exp` — whether a token must carry an `exp` claim.
      Default `true`: a token without `exp` never expires, so it is
      rejected with `{:claim_mismatch, :exp}`. Set to `false` only for
      an issuer that deliberately mints non-expiring tokens.
    * any other key — treated as a claim name to validate, with the
      expected value. The expected may be:

      * a literal value — equality; when the claim itself is a list
        (a multi-valued `aud`), the literal must be one of its members
      * `nil` — the claim must be absent
      * a function `(value -> boolean)` — runs against the claim
        (`nil` when the claim is absent)
      * a list — claim must be one of these; a list-valued claim
        matches when any of its members is in the list

  `exp` is required and checked automatically, and `nbf` is checked
  when present; you don't need to put them in `validate`. A present
  but non-numeric `exp` / `nbf` is a `{:claim_mismatch, _}`.

  `:leeway` and `:require_exp` are options, not claim names, so claims
  called `leeway` or `require_exp` cannot be validated through this
  list; check them on the returned claims instead.
  """
  @default_leeway_seconds 30

  @spec verify(String.t(), Joken.Signer.t(), validate()) :: verify_result()
  def verify(token, %Joken.Signer{} = signer, opts \\ []) do
    {leeway, opts} = pop_option(opts, :leeway, @default_leeway_seconds)
    {require_exp?, validate} = pop_option(opts, :require_exp, true)

    with {:ok, claims} <- decode_and_verify(token, signer),
         :ok <- check_exp(claims, leeway, require_exp?),
         :ok <- check_nbf(claims, leeway),
         :ok <- check_validate(claims, validate) do
      {:ok, claims}
    end
  end

  defp pop_option(opts, key, default) when is_list(opts), do: Keyword.pop(opts, key, default)
  defp pop_option(opts, key, default) when is_map(opts), do: Map.pop(opts, key, default)

  defp decode_and_verify(token, signer) do
    case Joken.verify(token, signer) do
      {:ok, claims} ->
        {:ok, normalize_null(claims)}

      {:error, reason} ->
        {:error, classify(reason)}
    end
  end

  # Depending on the JSON backend JOSE picked, a JSON `null` arrives as
  # the atom `:null` rather than `nil`. Left alone it is truthy, so a
  # `"tenant_id": null` claim would pass for a tenant and a `nil`
  # expectation would not see the claim as absent.
  defp normalize_null(:null), do: nil
  defp normalize_null(list) when is_list(list), do: Enum.map(list, &normalize_null/1)

  defp normalize_null(map) when is_map(map),
    do: Map.new(map, fn {key, value} -> {key, normalize_null(value)} end)

  defp normalize_null(other), do: other

  defp classify(:signature_error), do: :bad_signature
  defp classify(:invalid_signature), do: :bad_signature
  defp classify(:token_malformed), do: :bad_signature
  defp classify(other), do: {:joken_error, other}

  # `exp` / `nbf` are NumericDates (RFC 7519 §2): integers or floats. A
  # present but non-numeric value is rejected rather than skipped, so a
  # malformed `exp` can never yield a token that does not expire.
  defp check_exp(%{"exp" => exp}, leeway, _) when is_number(exp) do
    if exp + leeway < System.system_time(:second), do: {:error, :expired}, else: :ok
  end

  defp check_exp(%{"exp" => exp}, _, _) when not is_nil(exp),
    do: {:error, {:claim_mismatch, :exp}}

  # No `exp` (or a JSON null): such a token never expires, so it is only
  # accepted when the operator opted out of the requirement.
  defp check_exp(_, _, false), do: :ok
  defp check_exp(_, _, _), do: {:error, {:claim_mismatch, :exp}}

  defp check_nbf(%{"nbf" => nbf}, leeway) when is_number(nbf) do
    if nbf - leeway > System.system_time(:second), do: {:error, :not_yet_valid}, else: :ok
  end

  defp check_nbf(%{"nbf" => nbf}, _) when not is_nil(nbf), do: {:error, {:claim_mismatch, :nbf}}
  defp check_nbf(_, _), do: :ok

  defp check_validate(claims, validate) do
    Enum.reduce_while(validate, :ok, fn {name, expected}, :ok ->
      key = to_string(name)
      value = Map.get(claims, key)

      if matches?(value, expected) do
        {:cont, :ok}
      else
        {:halt, {:error, {:claim_mismatch, name}}}
      end
    end)
  end

  defp matches?(value, nil), do: is_nil(value)
  defp matches?(value, fun) when is_function(fun, 1), do: !!fun.(value)

  defp matches?(value, list) when is_list(list) and is_list(value),
    do: Enum.any?(value, &(&1 in list))

  defp matches?(value, list) when is_list(list), do: value in list
  defp matches?(value, expected) when is_list(value), do: expected in value
  defp matches?(value, expected), do: value == expected
end
