defmodule AshJwt.PlugTest do
  use ExUnit.Case, async: true
  import Plug.Test
  import Plug.Conn

  alias AshJwt.{Actor, Test.Helpers}
  alias AshJwt.Plug, as: JwtPlug

  setup do
    {:ok, signer: Helpers.hs_signer()}
  end

  defp request(token, opts) do
    conn(:get, "/protected")
    |> put_req_header("authorization", "Bearer " <> token)
    |> JwtPlug.call(JwtPlug.init(opts))
  end

  describe "init/1" do
    test "raises without a signer" do
      assert_raise ArgumentError, ~r/signer/, fn ->
        JwtPlug.init([])
      end
    end

    test "fills in defaults", %{signer: signer} do
      opts = JwtPlug.init(signer: signer)
      assert opts[:assign_as] == :ash_jwt_actor
      assert opts[:on_failure] == :halt_with_401
      assert opts[:scheme] == "Bearer"
    end

    test "rejects an :on_failure handler with the wrong arity", %{signer: signer} do
      handler = fn _reason -> :nope end

      assert_raise ArgumentError, ~r/on_failure/, fn ->
        JwtPlug.init(signer: signer, on_failure: {:halt_with, handler})
      end
    end

    test "rejects an unknown :on_failure value", %{signer: signer} do
      assert_raise ArgumentError, ~r/on_failure/, fn ->
        JwtPlug.init(signer: signer, on_failure: :explode)
      end
    end
  end

  describe "happy path" do
    test "valid token assigns the actor", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "tenant_id" => "acme"}, signer)
      conn = request(token, signer: signer)

      refute conn.halted
      actor = conn.assigns[:ash_jwt_actor]
      assert %Actor{} = actor
      assert actor.subject == "d1"
      assert actor.tenant_id == "acme"
    end

    test "auth scheme is matched case-insensitively", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1"}, signer)

      conn =
        conn(:get, "/protected")
        |> put_req_header("authorization", "bearer " <> token)
        |> JwtPlug.call(JwtPlug.init(signer: signer))

      refute conn.halted
      assert %Actor{subject: "d1"} = conn.assigns[:ash_jwt_actor]
    end

    test "a custom :scheme replaces Bearer", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1"}, signer)
      opts = JwtPlug.init(signer: signer, scheme: "Token")

      conn =
        conn(:get, "/protected")
        |> put_req_header("authorization", "Token " <> token)
        |> JwtPlug.call(opts)

      assert %Actor{subject: "d1"} = conn.assigns[:ash_jwt_actor]

      conn =
        conn(:get, "/protected")
        |> put_req_header("authorization", "Bearer " <> token)
        |> JwtPlug.call(opts)

      assert conn.status == 401
      assert Jason.decode!(conn.resp_body)["error"] == "missing_token"
    end

    test "init/1 rejects a non-atom :assign_as", %{signer: signer} do
      assert_raise ArgumentError, ~r/assign_as/, fn ->
        JwtPlug.init(signer: signer, assign_as: "actor")
      end
    end

    test "assign_as routes to a different conn key", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1"}, signer)
      conn = request(token, signer: signer, assign_as: :device_identity)

      refute conn.halted
      assert %Actor{} = conn.assigns[:device_identity]
      assert conn.assigns[:ash_jwt_actor] == nil
    end
  end

  describe "rejection branches" do
    test "no Authorization header → 401 missing_token", %{signer: signer} do
      conn =
        conn(:get, "/protected")
        |> JwtPlug.call(JwtPlug.init(signer: signer))

      assert conn.status == 401
      assert Jason.decode!(conn.resp_body)["error"] == "missing_token"
    end

    test "wrong scheme → 401 missing_token", %{signer: signer} do
      conn =
        conn(:get, "/protected")
        |> put_req_header("authorization", "Basic deadbeef")
        |> JwtPlug.call(JwtPlug.init(signer: signer))

      assert conn.status == 401
      assert Jason.decode!(conn.resp_body)["error"] == "missing_token"
    end

    test "malformed token → 401 bad_signature", %{signer: signer} do
      conn = request("not-a-real-token", signer: signer)
      assert conn.status == 401
      assert Jason.decode!(conn.resp_body)["error"] == "bad_signature"
    end

    test "wrong signing key → 401 bad_signature", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1"}, signer)
      other = AshJwt.Verifier.signer(:hs256, "different-secret-of-sufficient-length")

      conn = request(token, signer: other)
      assert conn.status == 401
      assert Jason.decode!(conn.resp_body)["error"] == "bad_signature"
    end

    test "expired → 401 expired", %{signer: signer} do
      token =
        Joken.encode_and_sign(%{"sub" => "d1", "exp" => System.system_time(:second) - 60}, signer)
        |> elem(1)

      conn = request(token, signer: signer)
      assert conn.status == 401
      assert Jason.decode!(conn.resp_body)["error"] == "expired"
    end

    test "not yet valid → 401 not_yet_valid", %{signer: signer} do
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

      conn = request(token, signer: signer)
      assert conn.status == 401
      assert Jason.decode!(conn.resp_body)["error"] == "not_yet_valid"
    end

    test "token without exp → 403 claim_mismatch on exp", %{signer: signer} do
      {:ok, token, _} = Joken.encode_and_sign(%{"sub" => "d1"}, signer)

      conn = request(token, signer: signer)
      assert conn.halted
      assert conn.status == 403
      assert Jason.decode!(conn.resp_body) == %{"error" => "claim_mismatch", "claim" => "exp"}
      assert conn.assigns[:ash_jwt_actor] == nil
    end

    test "token without exp is accepted when the operator opts out", %{signer: signer} do
      {:ok, token, _} = Joken.encode_and_sign(%{"sub" => "d1"}, signer)

      conn = request(token, signer: signer, validate: [require_exp: false])
      refute conn.halted
      assert %Actor{subject: "d1", expires_at: nil} = conn.assigns[:ash_jwt_actor]
    end

    test "claim mismatch → 403 claim_mismatch with the offending claim", %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1", "iss" => "wrong"}, signer)

      conn = request(token, signer: signer, validate: [iss: "right"])
      assert conn.status == 403
      body = Jason.decode!(conn.resp_body)
      assert body["error"] == "claim_mismatch"
      assert body["claim"] == "iss"
    end
  end

  describe "response_for/1 fallbacks" do
    test "{:joken_error, _} surfaces as 401 bad_signature" do
      assert {401, "bad_signature", %{}} =
               JwtPlug.response_for({:joken_error, :some_new_reason})
    end

    test "unknown reason atom surfaces as 401 bad_signature" do
      assert {401, "bad_signature", %{}} =
               JwtPlug.response_for(:wholly_unrecognised)
    end
  end

  describe ":on_failure modes" do
    test ":assign_only continues with ash_jwt_error set", %{signer: signer} do
      conn =
        conn(:get, "/protected")
        |> JwtPlug.call(JwtPlug.init(signer: signer, on_failure: :assign_only))

      refute conn.halted
      assert conn.assigns[:ash_jwt_error] == :missing_token
    end

    test ":assign_only with a present-but-invalid token assigns the verify reason",
         %{signer: signer} do
      token = Helpers.issue(%{"sub" => "d1"}, signer)
      other = AshJwt.Verifier.signer(:hs256, "different-secret-of-sufficient-length")

      conn =
        conn(:get, "/protected")
        |> put_req_header("authorization", "Bearer " <> token)
        |> JwtPlug.call(JwtPlug.init(signer: other, on_failure: :assign_only))

      refute conn.halted
      assert conn.assigns[:ash_jwt_error] == :bad_signature
      assert conn.assigns[:ash_jwt_actor] == nil
    end

    test ":halt_with passes the conn + reason to a custom function", %{signer: signer} do
      handler = fn conn, reason ->
        conn
        |> put_resp_content_type("text/plain")
        |> Plug.Conn.send_resp(418, "tea: #{inspect(reason)}")
        |> Plug.Conn.halt()
      end

      conn =
        conn(:get, "/protected")
        |> JwtPlug.call(JwtPlug.init(signer: signer, on_failure: {:halt_with, handler}))

      assert conn.status == 418
      assert conn.resp_body =~ "missing_token"
    end
  end
end
