defmodule AshJwt.VerifierTest do
  use ExUnit.Case, async: true

  alias AshJwt.Test.Helpers
  alias AshJwt.Verifier

  setup do
    {:ok, signer: Helpers.hs_signer()}
  end

  describe "verify/3 success" do
    test "valid token", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "device-001"}, signer)
      assert {:ok, claims} = Verifier.verify(token, signer)
      assert claims["sub"] == "device-001"
    end

    test "checks every claim in `validate` (keyword)", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "tenant_id" => "acme", "iss" => "x"}, signer)

      assert {:ok, _} =
               Verifier.verify(token, signer, iss: "x", tenant_id: &is_binary/1)
    end

    test "checks every claim in `validate` (map)", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "tenant_id" => "acme", "iss" => "x"}, signer)

      assert {:ok, _} =
               Verifier.verify(token, signer, %{iss: "x", tenant_id: &is_binary/1})
    end

    test "list expectation matches when value is in the list", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "aud" => "soot-devices"}, signer)
      assert {:ok, _} = Verifier.verify(token, signer, aud: ["soot-devices", "other"])
    end

    test "list-valued claim matches when any audience is expected", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "aud" => ["soot-devices", "internal"]}, signer)

      assert {:ok, _} =
               Verifier.verify(token, signer, aud: ["soot-devices", "internal"])

      assert {:ok, _} =
               Verifier.verify(token, signer, aud: ["internal"])

      assert {:error, {:claim_mismatch, :aud}} =
               Verifier.verify(token, signer, aud: ["other"])
    end

    test "literal expectation matches a member of a list-valued claim", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "aud" => ["soot-devices", "internal"]}, signer)

      assert {:ok, _} = Verifier.verify(token, signer, aud: "soot-devices")

      assert {:error, {:claim_mismatch, :aud}} =
               Verifier.verify(token, signer, aud: "other")
    end

    test "float exp / nbf are honoured as NumericDates", %{signer: signer} do
      now = System.system_time(:second)

      expired = Helpers.issue(%{"sub" => "d1", "exp" => now - 3600.5}, signer)
      assert {:error, :expired} = Verifier.verify(expired, signer)

      early = Helpers.issue(%{"sub" => "d1", "nbf" => now + 3600.5}, signer)
      assert {:error, :not_yet_valid} = Verifier.verify(early, signer)

      fine = Helpers.issue(%{"sub" => "d1", "exp" => now + 600.5, "nbf" => now - 1.5}, signer)
      assert {:ok, _} = Verifier.verify(fine, signer)
    end

    test "non-numeric exp / nbf are rejected instead of skipped", %{signer: signer} do
      bad_exp = Helpers.issue(%{"sub" => "d1", "exp" => "never"}, signer)
      assert {:error, {:claim_mismatch, :exp}} = Verifier.verify(bad_exp, signer)

      bad_nbf = Helpers.issue(%{"sub" => "d1", "nbf" => "whenever"}, signer)
      assert {:error, {:claim_mismatch, :nbf}} = Verifier.verify(bad_nbf, signer)
    end

    test "JSON null claims come back as nil, at any depth", %{signer: signer} do
      token =
        Helpers.issue(
          %{"sub" => "d1", "tenant_id" => nil, "ctx" => %{"a" => nil, "b" => [nil, 1]}},
          signer
        )

      assert {:ok, claims} = Verifier.verify(token, signer, tenant_id: nil)
      assert claims["tenant_id"] == nil
      assert claims["ctx"] == %{"a" => nil, "b" => [nil, 1]}

      assert {:error, {:claim_mismatch, :tenant_id}} =
               Verifier.verify(token, signer, tenant_id: &is_binary/1)
    end

    test "nil expectation matches only when the claim is absent", %{signer: signer} do
      absent = Helpers.issue(%{"sub" => "d1"}, signer)
      assert {:ok, _} = Verifier.verify(absent, signer, tenant_id: nil)

      present = Helpers.issue(%{"sub" => "d1", "tenant_id" => "acme"}, signer)

      assert {:error, {:claim_mismatch, :tenant_id}} =
               Verifier.verify(present, signer, tenant_id: nil)
    end
  end

  describe "verify/3 failures" do
    test "bad signature", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1"}, signer)
      other = AshJwt.Verifier.signer(:hs256, "wrong-secret-of-sufficient-length")

      assert {:error, :bad_signature} = Verifier.verify(token, other)
    end

    test "expired token", %{signer: signer} do
      token =
        Joken.encode_and_sign(%{"sub" => "d1", "exp" => System.system_time(:second) - 60}, signer)
        |> elem(1)

      assert {:error, :expired} = Verifier.verify(token, signer)
    end

    test "not yet valid", %{signer: signer} do
      token =
        Joken.encode_and_sign(
          %{
            "sub" => "d1",
            "nbf" => System.system_time(:second) + 600,
            "exp" => System.system_time(:second) + 1200
          },
          signer
        )
        |> elem(1)

      assert {:error, :not_yet_valid} = Verifier.verify(token, signer)
    end

    test "a token without exp is rejected by default", %{signer: signer} do
      {:ok, token, _} = Joken.encode_and_sign(%{"sub" => "d1"}, signer)

      assert {:error, {:claim_mismatch, :exp}} = Verifier.verify(token, signer)
      assert {:error, {:claim_mismatch, :exp}} = Verifier.verify(token, signer, %{})
      assert {:error, {:claim_mismatch, :exp}} = Verifier.verify(token, signer, require_exp: true)
    end

    test "a null exp is treated as absent", %{signer: signer} do
      {:ok, token, _} = Joken.encode_and_sign(%{"sub" => "d1", "exp" => nil}, signer)

      assert {:error, {:claim_mismatch, :exp}} = Verifier.verify(token, signer)
      assert {:ok, _} = Verifier.verify(token, signer, require_exp: false)
    end

    test "require_exp: false accepts a token without exp (keyword and map)", %{signer: signer} do
      {:ok, token, _} = Joken.encode_and_sign(%{"sub" => "d1"}, signer)

      assert {:ok, %{"sub" => "d1"}} = Verifier.verify(token, signer, require_exp: false)
      assert {:ok, %{"sub" => "d1"}} = Verifier.verify(token, signer, %{require_exp: false})
    end

    test "require_exp: false still enforces an exp that is present", %{signer: signer} do
      expired =
        Helpers.issue(%{"sub" => "d1", "exp" => System.system_time(:second) - 600}, signer)

      assert {:error, :expired} = Verifier.verify(expired, signer, require_exp: false)

      bad = Helpers.issue(%{"sub" => "d1", "exp" => "never"}, signer)
      assert {:error, {:claim_mismatch, :exp}} = Verifier.verify(bad, signer, require_exp: false)
    end

    test "leeway given in a map is honoured", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "exp" => System.system_time(:second) - 5}, signer)

      assert {:ok, _} = Verifier.verify(token, signer, %{})
      assert {:error, :expired} = Verifier.verify(token, signer, %{leeway: 0})
    end

    test "expired within default leeway (30s) is still accepted", %{signer: signer} do
      token =
        Joken.encode_and_sign(%{"sub" => "d1", "exp" => System.system_time(:second) - 5}, signer)
        |> elem(1)

      assert {:ok, _} = Verifier.verify(token, signer)
    end

    test "expired beyond default leeway is rejected", %{signer: signer} do
      token =
        Joken.encode_and_sign(%{"sub" => "d1", "exp" => System.system_time(:second) - 60}, signer)
        |> elem(1)

      assert {:error, :expired} = Verifier.verify(token, signer)
    end

    test "nbf within default leeway is accepted", %{signer: signer} do
      token =
        Joken.encode_and_sign(
          %{
            "sub" => "d1",
            "nbf" => System.system_time(:second) + 5,
            "exp" => System.system_time(:second) + 60
          },
          signer
        )
        |> elem(1)

      assert {:ok, _} = Verifier.verify(token, signer)
    end

    test "leeway: 0 enforces strict expiry", %{signer: signer} do
      token =
        Joken.encode_and_sign(%{"sub" => "d1", "exp" => System.system_time(:second) - 1}, signer)
        |> elem(1)

      assert {:error, :expired} = Verifier.verify(token, signer, leeway: 0)
    end

    test "claim mismatch (literal)", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "iss" => "wrong"}, signer)
      assert {:error, {:claim_mismatch, :iss}} = Verifier.verify(token, signer, iss: "right")
    end

    test "claim mismatch (predicate)", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "tenant_id" => 42}, signer)

      assert {:error, {:claim_mismatch, :tenant_id}} =
               Verifier.verify(token, signer, tenant_id: &is_binary/1)
    end

    test "claim mismatch (list)", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "aud" => "stranger"}, signer)

      assert {:error, {:claim_mismatch, :aud}} =
               Verifier.verify(token, signer, aud: ["soot-devices", "internal"])
    end

    test "malformed token collapses to bad_signature", %{signer: signer} do
      assert {:error, :bad_signature} = Verifier.verify("not-a-jwt", signer)
      assert {:error, :bad_signature} = Verifier.verify("aaa.bbb.ccc", signer)
    end
  end

  describe "signer/2" do
    test "hs256 with a binary secret returns a Joken.Signer" do
      assert %Joken.Signer{} = AshJwt.Verifier.signer(:hs256, "abc-of-sufficient-length")
    end
  end

  describe "signer/2 asymmetric (RS256)" do
    setup do
      private = X509.PrivateKey.new_rsa(2048)
      public = X509.PublicKey.derive(private)
      private_pem = X509.PrivateKey.to_pem(private)
      public_pem = X509.PublicKey.to_pem(public)

      tmp = Path.join(System.tmp_dir!(), "ash_jwt_pub_#{System.unique_integer([:positive])}.pem")
      File.write!(tmp, public_pem)
      on_exit(fn -> File.rm(tmp) end)

      {:ok,
       private_signer: signer_for_jwk(:rs256, private_pem),
       public_pem: public_pem,
       public_pem_path: tmp}
    end

    test "PEM string round-trips a verified token", %{
      private_signer: priv_signer,
      public_pem: public_pem
    } do
      pub_signer = AshJwt.Verifier.signer(:rs256, public_pem)
      token = Helpers.issue(%{"sub" => "device-rsa"}, priv_signer)

      assert {:ok, claims} = Verifier.verify(token, pub_signer)
      assert claims["sub"] == "device-rsa"
    end

    test "PEM file path round-trips a verified token", %{
      private_signer: priv_signer,
      public_pem_path: path
    } do
      pub_signer = AshJwt.Verifier.signer(:rs256, path)
      token = Helpers.issue(%{"sub" => "device-rsa-path"}, priv_signer)

      assert {:ok, claims} = Verifier.verify(token, pub_signer)
      assert claims["sub"] == "device-rsa-path"
    end

    test "missing PEM file raises ArgumentError that names the path" do
      path = "/tmp/no-such-ash-jwt-pem-#{System.unique_integer([:positive])}.pem"

      assert_raise ArgumentError, ~r/#{Regex.escape(path)}/, fn ->
        AshJwt.Verifier.signer(:rs256, path)
      end
    end

    test "garbage PEM string raises ArgumentError" do
      assert_raise ArgumentError, ~r/parse/, fn ->
        AshJwt.Verifier.signer(:rs256, "-----BEGIN garbage not actually a key-----")
      end
    end
  end

  describe "signer/2 covers every documented algorithm" do
    test "HS256 / HS384 / HS512" do
      for alg <- [:hs256, :hs384, :hs512] do
        signer = Verifier.signer(alg, "shared-secret-of-sufficient-length-for-any-hmac-variant-x")
        token = Helpers.issue(%{"sub" => "d1"}, signer)

        assert {:ok, %{"sub" => "d1"}} = Verifier.verify(token, signer)
        assert Joken.peek_header(token) |> elem(1) |> Map.fetch!("alg") == alg_name(alg)
      end
    end

    test "RS* and PS* with an RSA public key" do
      private = X509.PrivateKey.new_rsa(2048)
      private_pem = X509.PrivateKey.to_pem(private)
      public_pem = private |> X509.PublicKey.derive() |> X509.PublicKey.to_pem()

      for alg <- [:rs256, :rs384, :rs512, :ps256, :ps384, :ps512] do
        token = Helpers.issue(%{"sub" => "d1"}, signer_for_jwk(alg, private_pem))

        assert {:ok, %{"sub" => "d1"}} = Verifier.verify(token, Verifier.signer(alg, public_pem))
        assert Joken.peek_header(token) |> elem(1) |> Map.fetch!("alg") == alg_name(alg)
      end
    end

    test "ES256 / ES384 / ES512 with the matching curve" do
      for {alg, curve} <- [es256: :secp256r1, es384: :secp384r1, es512: :secp521r1] do
        private = X509.PrivateKey.new_ec(curve)
        public_pem = private |> X509.PublicKey.derive() |> X509.PublicKey.to_pem()

        token =
          Helpers.issue(%{"sub" => "d1"}, signer_for_jwk(alg, X509.PrivateKey.to_pem(private)))

        assert {:ok, %{"sub" => "d1"}} = Verifier.verify(token, Verifier.signer(alg, public_pem))
      end
    end

    test "a token signed with a different algorithm than the signer's is rejected" do
      private = X509.PrivateKey.new_rsa(2048)
      private_pem = X509.PrivateKey.to_pem(private)
      public_pem = private |> X509.PublicKey.derive() |> X509.PublicKey.to_pem()

      rs_token = Helpers.issue(%{"sub" => "d1"}, signer_for_jwk(:rs256, private_pem))

      assert {:error, :bad_signature} =
               Verifier.verify(rs_token, Verifier.signer(:ps256, public_pem))

      # Key-confusion: an HS256 token keyed with the public PEM must not
      # pass a verifier configured for RS256.
      forged = Helpers.issue(%{"sub" => "d1"}, Verifier.signer(:hs256, public_pem))

      assert {:error, :bad_signature} =
               Verifier.verify(forged, Verifier.signer(:rs256, public_pem))
    end

    test "an unknown algorithm is not accepted" do
      alg = String.to_atom("none")
      assert_raise FunctionClauseError, fn -> Verifier.signer(alg, "secret") end
    end
  end

  defp alg_name(alg), do: alg |> Atom.to_string() |> String.upcase()

  defp signer_for_jwk(alg, private_pem) do
    Joken.Signer.create(alg |> Atom.to_string() |> String.upcase(), %{"pem" => private_pem})
  end
end
