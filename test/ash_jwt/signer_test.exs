defmodule AshJwt.SignerTest do
  # Touches the environment and the node-wide signer cache.
  use ExUnit.Case, async: false
  import Plug.Test
  import Plug.Conn

  alias AshJwt.{Actor, Signer, Test.Helpers, Verifier}

  @secret "runtime-secret-of-sufficient-length"
  @env_var "ASH_JWT_SIGNER_TEST_KEY"
  @pipeline_pem Path.join(System.tmp_dir!(), "ash_jwt_signer_test_pipeline_pub.pem")

  defmodule Keys do
    @moduledoc false
    def secret, do: Process.get(:ash_jwt_test_secret, "mfa-secret-of-sufficient-length")
    def secret(suffix), do: "mfa-secret-of-sufficient-length-" <> suffix
    def spec, do: {:hs256, {__MODULE__, :secret, ["spec"]}}
    def signer, do: AshJwt.Verifier.signer(:hs256, "prebuilt-secret-of-sufficient-length")
    def not_a_key, do: :nope
    def not_a_spec, do: "just a string"

    def counted do
      send(Process.get(:ash_jwt_test_pid, self()), :key_loaded)
      "counted-secret-of-sufficient-length"
    end
  end

  # The options below are evaluated while this test file compiles, as
  # they would be in a router. The PEM file and the environment variable
  # do not exist yet at that point.
  defmodule FilePipeline do
    @moduledoc false
    use Plug.Builder

    plug(AshJwt.Plug,
      signer:
        {:rs256, {:file, Path.join(System.tmp_dir!(), "ash_jwt_signer_test_pipeline_pub.pem")}}
    )

    plug(:ok)

    def ok(conn, _), do: send_resp(conn, 200, conn.assigns.ash_jwt_actor.subject)
  end

  defmodule EnvPipeline do
    @moduledoc false
    use Plug.Builder

    plug(AshJwt.Plug, signer: {:hs256, {:system, "ASH_JWT_SIGNER_TEST_KEY"}})
    plug(:ok)

    def ok(conn, _), do: send_resp(conn, 200, conn.assigns.ash_jwt_actor.subject)
  end

  defmodule MfaPipeline do
    @moduledoc false
    use Plug.Builder

    plug(AshJwt.Plug, signer: {AshJwt.SignerTest.Keys, :spec, []})
    plug(AshJwt.Plug, signer: &AshJwt.SignerTest.Keys.spec/0, assign_as: :again)
    plug(:ok)

    def ok(conn, _), do: send_resp(conn, 200, conn.assigns.again.subject)
  end

  setup do
    Signer.clear_cache()
    System.delete_env(@env_var)
    File.rm(@pipeline_pem)

    on_exit(fn ->
      Signer.clear_cache()
      System.delete_env(@env_var)
      File.rm(@pipeline_pem)
    end)

    :ok
  end

  defp rsa_pair do
    private = X509.PrivateKey.new_rsa(2048)
    public_pem = private |> X509.PublicKey.derive() |> X509.PublicKey.to_pem()
    private_signer = Joken.Signer.create("RS256", %{"pem" => X509.PrivateKey.to_pem(private)})
    {private_signer, public_pem}
  end

  defp ec_pair do
    private = X509.PrivateKey.new_ec(:secp256r1)
    public_pem = private |> X509.PublicKey.derive() |> X509.PublicKey.to_pem()
    private_signer = Joken.Signer.create("ES256", %{"pem" => X509.PrivateKey.to_pem(private)})
    {private_signer, public_pem}
  end

  defp tmp_file(contents) do
    path = Path.join(System.tmp_dir!(), "ash_jwt_signer_#{System.unique_integer([:positive])}")
    File.write!(path, contents)
    on_exit(fn -> File.rm(path) end)
    path
  end

  defp get(pipeline, token) do
    conn(:get, "/")
    |> put_req_header("authorization", "Bearer " <> token)
    |> pipeline.call(pipeline.init([]))
  end

  describe "validate!/1" do
    test "accepts every documented form without touching the key" do
      for spec <- [
            Helpers.hs_signer(),
            {:hs256, "secret"},
            {:rs256, {:file, "/no/such/file.pem"}},
            {:es256, {:system, "ASH_JWT_NO_SUCH_VAR"}},
            {:hs512, {Keys, :secret, []}},
            {:hs384, &Keys.secret/0},
            {Keys, :spec, []},
            &Keys.spec/0
          ] do
        assert Signer.validate!(spec) == spec
      end
    end

    test "rejects unknown algorithms, bad key sources and other shapes" do
      for spec <- [
            {:none, "secret"},
            {:hs999, "secret"},
            {:hs256, :atom},
            {:hs256, {:file, :not_a_path}},
            {:hs256, {:env, "VAR"}},
            {:hs256, fn _ -> "arity one" end},
            "a-bare-secret",
            :hs256,
            fn _ -> :arity_one end,
            nil
          ] do
        assert_raise ArgumentError, ~r/invalid signer/, fn -> Signer.validate!(spec) end
      end
    end

    test "the error does not echo a secret held in the spec" do
      error = assert_raise ArgumentError, fn -> Signer.validate!({:hs999, "s3cret-value"}) end
      refute error.message =~ "s3cret-value"
    end
  end

  describe "resolve!/1 key sources" do
    test "a Joken.Signer is returned unchanged" do
      signer = Helpers.hs_signer()
      assert Signer.resolve!(signer) == signer
    end

    test "binary secret" do
      token = Helpers.issue(%{"sub" => "d1"}, Verifier.signer(:hs256, @secret))
      assert {:ok, _} = Verifier.verify(token, Signer.resolve!({:hs256, @secret}))
    end

    test "binary PEM" do
      {private, public_pem} = rsa_pair()
      token = Helpers.issue(%{"sub" => "d1"}, private)
      assert {:ok, _} = Verifier.verify(token, Signer.resolve!({:rs256, public_pem}))
    end

    test "{:file, path} with an RSA public key" do
      {private, public_pem} = rsa_pair()
      path = tmp_file(public_pem)
      token = Helpers.issue(%{"sub" => "d1"}, private)

      assert {:ok, %{"sub" => "d1"}} =
               Verifier.verify(token, Signer.resolve!({:rs256, {:file, path}}))
    end

    test "{:file, path} with an EC public key" do
      {private, public_pem} = ec_pair()
      path = tmp_file(public_pem)
      token = Helpers.issue(%{"sub" => "d1"}, private)

      assert {:ok, %{"sub" => "d1"}} =
               Verifier.verify(token, Signer.resolve!({:es256, {:file, path}}))
    end

    test "{:file, path} for an HMAC secret uses the bytes as stored" do
      path = tmp_file(@secret <> "\n")
      signer = Signer.resolve!({:hs256, {:file, path}})

      with_newline = Helpers.issue(%{"sub" => "d1"}, Verifier.signer(:hs256, @secret <> "\n"))
      without = Helpers.issue(%{"sub" => "d1"}, Verifier.signer(:hs256, @secret))

      assert {:ok, _} = Verifier.verify(with_newline, signer)
      assert {:error, :bad_signature} = Verifier.verify(without, signer)
    end

    test "{:system, var}" do
      System.put_env(@env_var, @secret)
      token = Helpers.issue(%{"sub" => "d1"}, Verifier.signer(:hs256, @secret))

      assert {:ok, _} = Verifier.verify(token, Signer.resolve!({:hs256, {:system, @env_var}}))
    end

    test "{:system, var} holding a PEM" do
      {private, public_pem} = rsa_pair()
      System.put_env(@env_var, public_pem)
      token = Helpers.issue(%{"sub" => "d1"}, private)

      assert {:ok, _} = Verifier.verify(token, Signer.resolve!({:rs256, {:system, @env_var}}))
    end

    test "{module, function, args} and zero-arity function key sources" do
      token = Helpers.issue(%{"sub" => "d1"}, Verifier.signer(:hs256, Keys.secret("x")))

      assert {:ok, _} = Verifier.verify(token, Signer.resolve!({:hs256, {Keys, :secret, ["x"]}}))

      assert {:ok, _} =
               Verifier.verify(token, Signer.resolve!({:hs256, fn -> Keys.secret("x") end}))
    end

    test "a callable spec may return a spec or a Joken.Signer" do
      via_spec = Helpers.issue(%{"sub" => "d1"}, Verifier.signer(:hs256, Keys.secret("spec")))
      assert {:ok, _} = Verifier.verify(via_spec, Signer.resolve!({Keys, :spec, []}))
      assert {:ok, _} = Verifier.verify(via_spec, Signer.resolve!(&Keys.spec/0))

      prebuilt = Helpers.issue(%{"sub" => "d1"}, Keys.signer())
      assert {:ok, _} = Verifier.verify(prebuilt, Signer.resolve!({Keys, :signer, []}))
      assert {:ok, _} = Verifier.verify(prebuilt, Signer.resolve!(fn -> Keys.signer() end))
    end
  end

  describe "resolve!/1 failures" do
    test "missing file names the path" do
      path = "/tmp/ash-jwt-no-such-key-#{System.unique_integer([:positive])}.pem"

      assert_raise ArgumentError, ~r/#{Regex.escape(path)}/, fn ->
        Signer.resolve!({:rs256, {:file, path}})
      end
    end

    test "unset environment variable names the variable" do
      assert_raise ArgumentError, ~r/#{@env_var} is not set/, fn ->
        Signer.resolve!({:hs256, {:system, @env_var}})
      end
    end

    test "an empty secret is refused" do
      System.put_env(@env_var, "")

      assert_raise ArgumentError, ~r/environment variable #{@env_var} is empty/, fn ->
        Signer.resolve!({:hs256, {:system, @env_var}})
      end

      assert_raise ArgumentError, ~r/empty/, fn -> Signer.resolve!({:hs256, ""}) end
      assert_raise ArgumentError, ~r/empty/, fn -> Verifier.signer(:hs256, "") end
    end

    test "a file that is not a PEM names the file, not its contents" do
      path = tmp_file("definitely not a key")

      error =
        assert_raise ArgumentError, fn -> Signer.resolve!({:rs256, {:file, path}}) end

      assert error.message =~ path
      refute error.message =~ "definitely not a key"
    end

    test "a key function returning a non-binary" do
      assert_raise ArgumentError, ~r/Keys.not_a_key\/0 must return the key as a binary/, fn ->
        Signer.resolve!({:hs256, {Keys, :not_a_key, []}})
      end
    end

    test "a spec function returning something else" do
      assert_raise ArgumentError, ~r/must return a Joken.Signer or/, fn ->
        Signer.resolve!({Keys, :not_a_spec, []})
      end
    end

    test "a failed resolution is not cached" do
      spec = {:hs256, {:system, @env_var}}
      assert_raise ArgumentError, fn -> Signer.resolve!(spec) end

      System.put_env(@env_var, @secret)
      assert %Joken.Signer{} = Signer.resolve!(spec)
    end
  end

  describe "caching" do
    test "the key is loaded once per spec until the cache is cleared" do
      Process.put(:ash_jwt_test_pid, self())
      spec = {:hs256, {Keys, :counted, []}}

      first = Signer.resolve!(spec)
      assert_received :key_loaded
      assert Signer.resolve!(spec) == first
      refute_received :key_loaded

      assert Signer.clear_cache() == :ok
      assert Signer.resolve!(spec) == first
      assert_received :key_loaded
    end

    test "a changed key is not seen until the cache is cleared" do
      spec = {:hs256, {:system, @env_var}}
      System.put_env(@env_var, @secret)
      old = Helpers.issue(%{"sub" => "d1"}, Verifier.signer(:hs256, @secret))
      assert {:ok, _} = Verifier.verify(old, Signer.resolve!(spec))

      rotated = "rotated-secret-of-sufficient-length"
      System.put_env(@env_var, rotated)
      new = Helpers.issue(%{"sub" => "d1"}, Verifier.signer(:hs256, rotated))
      assert {:error, :bad_signature} = Verifier.verify(new, Signer.resolve!(spec))

      Signer.clear_cache()
      assert {:ok, _} = Verifier.verify(new, Signer.resolve!(spec))
    end
  end

  describe "AshJwt.Plug with a runtime spec in the `plug` macro" do
    test "a PEM file that did not exist at compile time is read on the first request" do
      refute File.exists?(@pipeline_pem)
      {private, public_pem} = rsa_pair()
      token = Helpers.issue(%{"sub" => "device-file"}, private)

      assert_raise ArgumentError, ~r/could not read key file/, fn ->
        get(FilePipeline, token)
      end

      File.write!(@pipeline_pem, public_pem)

      conn = get(FilePipeline, token)
      assert conn.status == 200
      assert conn.resp_body == "device-file"
      assert %Actor{subject: "device-file"} = conn.assigns.ash_jwt_actor

      # Cached: the file is no longer needed.
      File.rm!(@pipeline_pem)
      assert get(FilePipeline, token).status == 200
    end

    test "an environment variable set after compilation" do
      System.put_env(@env_var, @secret)
      token = Helpers.issue(%{"sub" => "device-env"}, Verifier.signer(:hs256, @secret))

      conn = get(EnvPipeline, token)
      assert conn.status == 200
      assert conn.resp_body == "device-env"

      other = Helpers.issue(%{"sub" => "x"}, Verifier.signer(:hs256, "x" <> @secret))
      assert get(EnvPipeline, other).status == 401
    end

    test "{module, function, args} and a remote capture" do
      token =
        Helpers.issue(%{"sub" => "device-mfa"}, Verifier.signer(:hs256, Keys.secret("spec")))

      conn = get(MfaPipeline, token)
      assert conn.status == 200
      assert conn.resp_body == "device-mfa"
    end

    test "a request without a token is answered without resolving the key" do
      conn = conn(:get, "/") |> EnvPipeline.call(EnvPipeline.init([]))
      assert conn.status == 401
      assert Jason.decode!(conn.resp_body)["error"] == "missing_token"
    end

    test "init/1 rejects a malformed spec" do
      assert_raise ArgumentError, ~r/invalid signer/, fn ->
        AshJwt.Plug.init(signer: {:rs256, {:path, "/etc/key.pem"}})
      end

      assert_raise ArgumentError, ~r/requires `:signer`/, fn ->
        AshJwt.Plug.init(signer: nil)
      end
    end
  end
end
