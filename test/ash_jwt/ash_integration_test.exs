defmodule AshJwt.AshIntegrationTest do
  # The ETS data layer is shared, so rows are scoped by a unique tenant
  # per test rather than by process.
  use ExUnit.Case, async: true
  import Plug.Test
  import Plug.Conn

  alias AshJwt.{Actor, Test.Helpers, Test.Reading}
  alias AshJwt.Plug, as: JwtPlug

  setup do
    {:ok, signer: Helpers.hs_signer(), tenant: "tenant-#{System.unique_integer([:positive])}"}
  end

  defp authenticate(claims, signer, opts \\ []) do
    conn(:get, "/readings")
    |> put_req_header("authorization", "Bearer " <> Helpers.issue(claims, signer))
    |> JwtPlug.call(JwtPlug.init([signer: signer] ++ opts))
  end

  defp seed(tenant, device, value) do
    Ash.Seed.seed!(Reading, %{tenant_id: tenant, device: device, value: value})
  end

  describe "actor" do
    test "the plug sets the Ash actor", %{signer: signer} do
      conn = authenticate(%{"sub" => "d1", "tenant_id" => "acme"}, signer)

      assert %Actor{subject: "d1", tenant_id: "acme"} = Ash.PlugHelpers.get_actor(conn)
      assert Ash.PlugHelpers.get_actor(conn) == conn.assigns.ash_jwt_actor
    end

    test "no tenant is set unless :tenant_claim is configured", %{signer: signer} do
      conn = authenticate(%{"sub" => "d1", "tenant_id" => "acme"}, signer)
      assert Ash.PlugHelpers.get_tenant(conn) == nil
    end

    test "a rejected request has no Ash actor", %{signer: signer} do
      conn =
        conn(:get, "/readings")
        |> put_req_header("authorization", "Bearer nope")
        |> JwtPlug.call(JwtPlug.init(signer: signer, on_failure: :assign_only))

      assert Ash.PlugHelpers.get_actor(conn) == nil
      assert Ash.PlugHelpers.get_tenant(conn) == nil
    end

    test "a read is filtered by a policy on the actor's tenant", %{signer: signer, tenant: tenant} do
      other = tenant <> "-other"
      seed(tenant, "d1", 1)
      seed(tenant, "d2", 2)
      seed(other, "d9", 9)

      conn = authenticate(%{"sub" => "d1", "tenant_id" => tenant}, signer)
      rows = Ash.read!(Reading, actor: Ash.PlugHelpers.get_actor(conn))
      assert rows |> Enum.map(& &1.value) |> Enum.sort() == [1, 2]

      conn = authenticate(%{"sub" => "d9", "tenant_id" => other}, signer)
      assert [%{value: 9}] = Ash.read!(Reading, actor: Ash.PlugHelpers.get_actor(conn))
    end

    test "without an actor the same read is forbidden", %{tenant: tenant} do
      seed(tenant, "d1", 1)
      assert {:error, %Ash.Error.Forbidden{}} = Ash.read(Reading, actor: nil, tenant: tenant)
    end

    test "a create is authorized by a check on the actor's subject", %{
      signer: signer,
      tenant: tenant
    } do
      conn =
        authenticate(%{"sub" => "d1", "tenant_id" => tenant}, signer, tenant_claim: :tenant_id)

      actor = Ash.PlugHelpers.get_actor(conn)
      ash_tenant = Ash.PlugHelpers.get_tenant(conn)

      assert {:ok, %{device: "d1", tenant_id: ^tenant}} =
               Reading
               |> Ash.Changeset.for_create(:record, %{device: "d1", value: 7},
                 actor: actor,
                 tenant: ash_tenant
               )
               |> Ash.create()

      assert {:error, %Ash.Error.Forbidden{}} =
               Reading
               |> Ash.Changeset.for_create(:record, %{device: "someone-else", value: 7},
                 actor: actor,
                 tenant: ash_tenant
               )
               |> Ash.create()

      assert {:error, %Ash.Error.Forbidden{}} =
               Reading
               |> Ash.Changeset.for_create(:record, %{device: "d1", value: 7},
                 actor: nil,
                 tenant: ash_tenant
               )
               |> Ash.create()
    end
  end

  describe ":tenant_claim" do
    test "sets the Ash tenant and the actor's tenant from the named claim", %{signer: signer} do
      conn =
        authenticate(%{"sub" => "d1", "org" => "acme", "tenant_id" => "ignored"}, signer,
          tenant_claim: "org"
        )

      refute conn.halted
      assert Ash.PlugHelpers.get_tenant(conn) == "acme"
      assert Ash.PlugHelpers.get_actor(conn).tenant_id == "acme"
    end

    test "the Ash tenant scopes a multitenant read", %{signer: signer, tenant: tenant} do
      other = tenant <> "-other"
      seed(tenant, "d1", 1)
      seed(other, "d9", 9)

      conn =
        authenticate(%{"sub" => "d1", "tenant_id" => tenant}, signer, tenant_claim: :tenant_id)

      assert [%{value: 1}] =
               Ash.read!(Reading,
                 actor: Ash.PlugHelpers.get_actor(conn),
                 tenant: Ash.PlugHelpers.get_tenant(conn)
               )
    end

    test "an integer tenant claim is accepted", %{signer: signer} do
      conn = authenticate(%{"sub" => "d1", "org" => 42}, signer, tenant_claim: :org)
      assert Ash.PlugHelpers.get_tenant(conn) == 42
    end

    test "a token without the claim is rejected with 403", %{signer: signer} do
      for claims <- [
            %{"sub" => "d1"},
            %{"sub" => "d1", "org" => nil},
            %{"sub" => "d1", "org" => ""},
            %{"sub" => "d1", "org" => ["a", "b"]},
            # The tenant_id / tid convention does not stand in for it.
            %{"sub" => "d1", "tenant_id" => "acme", "tid" => "acme"}
          ] do
        conn = authenticate(claims, signer, tenant_claim: :org)

        assert conn.halted
        assert conn.status == 403
        assert Jason.decode!(conn.resp_body) == %{"error" => "claim_mismatch", "claim" => "org"}
        assert Ash.PlugHelpers.get_actor(conn) == nil
        assert Ash.PlugHelpers.get_tenant(conn) == nil
        assert conn.assigns[:ash_jwt_actor] == nil
      end
    end

    test "init/1 rejects a tenant claim that is not a name", %{signer: signer} do
      assert_raise ArgumentError, ~r/tenant_claim/, fn ->
        JwtPlug.init(signer: signer, tenant_claim: 42)
      end
    end
  end
end
