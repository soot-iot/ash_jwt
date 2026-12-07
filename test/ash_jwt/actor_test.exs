defmodule AshJwt.ActorTest do
  use ExUnit.Case, async: true

  alias AshJwt.Actor

  test "from_claims pulls standard fields" do
    claims = %{
      "sub" => "device-001",
      "tenant_id" => "acme",
      "iss" => "issuer",
      "aud" => "soot-devices",
      "exp" => 1_900_000_000
    }

    actor = Actor.from_claims(claims, "the-token")

    assert actor.subject == "device-001"
    assert actor.tenant_id == "acme"
    assert actor.issuer == "issuer"
    assert actor.audience == "soot-devices"
    assert %DateTime{} = actor.expires_at
    assert actor.token == "the-token"
    assert actor.claims == claims
  end

  test "tenant_id falls back to `tid` when missing" do
    actor = Actor.from_claims(%{"sub" => "d1", "tid" => "acme"}, "tok")
    assert actor.tenant_id == "acme"
  end

  test "tenant_id wins over `tid` when both are present" do
    actor =
      Actor.from_claims(%{"sub" => "d1", "tenant_id" => "explicit", "tid" => "fallback"}, "tok")

    assert actor.tenant_id == "explicit"
  end

  test "tenant_claim reads the tenant from that claim only" do
    claims = %{"sub" => "d1", "org" => "acme", "tenant_id" => "other"}

    assert Actor.from_claims(claims, "tok", tenant_claim: :org).tenant_id == "acme"
    assert Actor.from_claims(claims, "tok", tenant_claim: "org").tenant_id == "acme"
    assert Actor.from_claims(claims, "tok", tenant_claim: :missing).tenant_id == nil
    assert Actor.from_claims(claims, "tok", tenant_claim: nil).tenant_id == "other"
  end

  test "non-integer exp leaves expires_at nil" do
    actor = Actor.from_claims(%{"sub" => "d1", "exp" => "not-a-unix"}, "tok")
    assert is_nil(actor.expires_at)
  end

  test "float exp is truncated to whole seconds" do
    actor = Actor.from_claims(%{"sub" => "d1", "exp" => 1_900_000_000.75}, "tok")
    assert actor.expires_at == DateTime.from_unix!(1_900_000_000)
  end

  test "out-of-range exp leaves expires_at nil" do
    actor = Actor.from_claims(%{"sub" => "d1", "exp" => 10 ** 20}, "tok")
    assert is_nil(actor.expires_at)
  end

  test "missing exp leaves expires_at nil" do
    actor = Actor.from_claims(%{"sub" => "d1"}, "tok")
    assert is_nil(actor.expires_at)
  end
end
