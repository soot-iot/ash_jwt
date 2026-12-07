defmodule AshJwt.Signer do
  @moduledoc """
  Resolves the verification key for `AshJwt.Plug` at request time.

  Options handed to the `plug` macro are evaluated when the router is
  compiled, so a key that only exists on the deployed machine (a mounted
  secret, an environment variable) cannot be read there. A signer *spec*
  describes where the key comes from; it is plain data, safe to compile
  into a release, and is turned into a `Joken.Signer` the first time a
  request needs it.

  ## Specs

    * `{alg, key_source}` — `alg` is one of the algorithms accepted by
      `AshJwt.Verifier.signer/2`; `key_source` says where the key
      material lives:

      * `{:file, path}` — read the file. For asymmetric algorithms it
        holds the PEM public key. For `:hs*` its bytes are the shared
        secret, exactly as stored (a trailing newline is part of the
        secret).
      * `{:system, "VAR"}` — read the environment variable.
      * `{module, function, args}` or a zero-arity function — call it;
        it returns the key material as a binary.
      * a binary — the material itself: the shared secret for `:hs*`,
        the PEM text for asymmetric algorithms. (Use `{:file, path}`
        for a path.)

    * `{module, function, args}` or a zero-arity function — call it; it
      returns a `Joken.Signer` or an `{alg, key_source}` spec.
    * a `Joken.Signer` — used as is.

  Inside the `plug` macro write functions as `{module, function, args}`
  or a remote capture (`&MyApp.Secrets.jwt_key/0`); Plug cannot compile
  an anonymous `fn` into the router.

  ## Caching and failures

  A spec is resolved once per node and the `Joken.Signer` is kept in
  `:persistent_term`, so the file, environment variable or function is
  not consulted again until the node restarts or `clear_cache/0` is
  called. A changed key is therefore picked up on restart, not live.

  A spec that cannot be resolved (missing file, unset variable, bad
  PEM, empty secret) raises `ArgumentError`. Nothing is cached in that
  case, so the next request tries again. To fail at boot instead of on
  the first request, call `resolve!/1` with the same spec from your
  application's `start/2`.
  """

  alias AshJwt.Verifier

  @type key_source ::
          String.t()
          | {:file, Path.t()}
          | {:system, String.t()}
          | {module(), atom(), [term()]}
          | (-> String.t())

  @type spec ::
          Joken.Signer.t()
          | {Verifier.algorithm(), key_source()}
          | {module(), atom(), [term()]}
          | (-> Joken.Signer.t() | {Verifier.algorithm(), key_source()})

  @doc """
  Check the shape of a signer spec without touching the key.

  Returns the spec, or raises `ArgumentError`. `AshJwt.Plug.init/1`
  calls this, so a malformed spec fails when the router is compiled.
  """
  @spec validate!(term()) :: spec()
  def validate!(%Joken.Signer{} = signer), do: signer
  def validate!(fun) when is_function(fun, 0), do: fun

  def validate!({module, function, args} = mfa)
      when is_atom(module) and is_atom(function) and is_list(args),
      do: mfa

  def validate!({alg, source} = spec) when is_atom(alg) do
    if Verifier.algorithm?(alg) and key_source?(source) do
      spec
    else
      invalid!(spec)
    end
  end

  def validate!(other), do: invalid!(other)

  @doc """
  Turn a signer spec into a `Joken.Signer`, reading the key if this is
  the first time the spec is seen on this node.

  Raises `ArgumentError` when the spec is malformed or the key cannot
  be loaded.
  """
  @spec resolve!(spec()) :: Joken.Signer.t()
  def resolve!(%Joken.Signer{} = signer), do: signer

  def resolve!(spec) do
    key = {__MODULE__, spec}

    case :persistent_term.get(key, nil) do
      %Joken.Signer{} = signer ->
        signer

      nil ->
        signer = build!(validate!(spec))
        :persistent_term.put(key, signer)
        signer
    end
  end

  @doc """
  Forget every cached signer, so each spec is resolved again on next
  use. Meant for tests and for an operator-driven reload; erasing
  `:persistent_term` entries is expensive, so do not call it per request.
  """
  @spec clear_cache() :: :ok
  def clear_cache do
    for {{__MODULE__, _spec} = key, _signer} <- :persistent_term.get() do
      :persistent_term.erase(key)
    end

    :ok
  end

  defp build!(%Joken.Signer{} = signer), do: signer

  defp build!({alg, source}) do
    {material, origin} = load!(source)
    Verifier.signer_from_key(alg, material, origin)
  end

  defp build!(callable) do
    case invoke(callable) do
      %Joken.Signer{} = signer ->
        signer

      {alg, _source} = spec when is_atom(alg) ->
        build!(validate!(spec))

      _other ->
        raise ArgumentError,
              "AshJwt.Signer: #{describe(callable)} must return a Joken.Signer or " <>
                "{algorithm, key_source}"
    end
  end

  defp load!(material) when is_binary(material), do: {material, "the configured key"}

  defp load!({:file, path}) do
    case File.read(path) do
      {:ok, contents} ->
        {contents, "file #{inspect(path)}"}

      {:error, reason} ->
        raise ArgumentError,
              "AshJwt.Signer: could not read key file #{inspect(path)}: " <>
                "#{:file.format_error(reason)}"
    end
  end

  defp load!({:system, var}) do
    case System.fetch_env(var) do
      {:ok, value} ->
        {value, "environment variable #{var}"}

      :error ->
        raise ArgumentError, "AshJwt.Signer: environment variable #{var} is not set"
    end
  end

  defp load!(callable) do
    case invoke(callable) do
      material when is_binary(material) ->
        {material, describe(callable)}

      _other ->
        raise ArgumentError,
              "AshJwt.Signer: #{describe(callable)} must return the key as a binary"
    end
  end

  defp invoke(fun) when is_function(fun, 0), do: fun.()
  defp invoke({module, function, args}), do: apply(module, function, args)

  defp describe(fun) when is_function(fun, 0), do: inspect(fun)

  defp describe({module, function, args}),
    do: "#{inspect(module)}.#{function}/#{length(args)}"

  defp shape({alg, _source}) when is_atom(alg), do: "{#{inspect(alg)}, ...}"
  defp shape(tuple) when is_tuple(tuple), do: "a #{tuple_size(tuple)}-element tuple"
  defp shape(fun) when is_function(fun), do: inspect(fun)
  defp shape(nil), do: "nil"
  defp shape(_), do: "unsupported value"

  defp key_source?(source) when is_binary(source), do: true
  defp key_source?({:file, path}) when is_binary(path), do: true
  defp key_source?({:system, var}) when is_binary(var), do: true
  defp key_source?(fun) when is_function(fun, 0), do: true

  defp key_source?({module, function, args})
       when is_atom(module) and is_atom(function) and is_list(args),
       do: true

  defp key_source?(_), do: false

  # The spec may hold a secret, so the message names its shape only.
  defp invalid!(spec) do
    raise ArgumentError,
          "AshJwt.Signer: invalid signer (#{shape(spec)}). Expected a Joken.Signer, " <>
            "{algorithm, key_source}, {module, function, args} or a zero-arity function; " <>
            "see the AshJwt.Signer docs"
  end
end
