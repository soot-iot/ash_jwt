defmodule AshJwt.Test.SubjectMatchesDevice do
  @moduledoc false
  use Ash.Policy.SimpleCheck

  @impl true
  def describe(_), do: "the actor is an AshJwt.Actor whose subject is the reading's device"

  @impl true
  def match?(%AshJwt.Actor{subject: subject}, %{changeset: %Ash.Changeset{} = changeset}, _)
      when is_binary(subject) do
    Ash.Changeset.get_attribute(changeset, :device) == subject
  end

  def match?(_, _, _), do: false
end

defmodule AshJwt.Test.Reading do
  @moduledoc false
  # A tenant-scoped resource whose policies look at the JWT actor.
  use Ash.Resource,
    domain: AshJwt.Test.Domain,
    data_layer: Ash.DataLayer.Ets,
    authorizers: [Ash.Policy.Authorizer]

  ets do
    private?(true)
  end

  multitenancy do
    strategy(:attribute)
    attribute(:tenant_id)
    global?(true)
  end

  attributes do
    uuid_primary_key(:id)
    attribute(:tenant_id, :string, allow_nil?: false, public?: true)
    attribute(:device, :string, allow_nil?: false, public?: true)
    attribute(:value, :integer, allow_nil?: false, public?: true)
  end

  actions do
    defaults([:read])

    create :record do
      accept([:device, :value])
    end
  end

  policies do
    # Any verified token may read; the filter narrows it to the rows of
    # the actor's own tenant.
    policy action_type(:read) do
      authorize_if(expr(tenant_id == ^actor(:tenant_id)))
    end

    # A device may only record readings under its own subject.
    policy action(:record) do
      authorize_if(AshJwt.Test.SubjectMatchesDevice)
    end
  end
end

defmodule AshJwt.Test.Domain do
  @moduledoc false
  use Ash.Domain, validate_config_inclusion?: false

  resources do
    resource(AshJwt.Test.Reading)
  end
end
