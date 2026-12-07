import Config

# Only for this repo's own test resources. Ash >= 3.39 requires the host
# application to choose how string length is counted; a library's config
# is not inherited.
config :ash, default_string_length_count: :codepoints

if File.exists?(Path.join([__DIR__, "#{config_env()}.exs"])) do
  import_config "#{config_env()}.exs"
end
