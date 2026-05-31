defmodule SymphonyElixirWeb.Plugs.ApiAuth do
  @moduledoc """
  Plug that enforces bearer-token authentication on API routes when
  `server.api_token` is configured.

  When no token is configured the plug is a no-op, preserving backwards
  compatibility for trusted-network deployments.
  """

  import Plug.Conn

  alias SymphonyElixir.Config

  @behaviour Plug

  @impl true
  @spec init(keyword()) :: keyword()
  def init(opts), do: opts

  @impl true
  @spec call(Plug.Conn.t(), keyword()) :: Plug.Conn.t()
  def call(conn, _opts) do
    case configured_token() do
      nil ->
        conn

      expected_token ->
        case get_bearer_token(conn) do
          {:ok, ^expected_token} ->
            conn

          _ ->
            conn
            |> put_resp_content_type("application/json")
            |> send_resp(401, Jason.encode!(%{error: %{code: "unauthorized", message: "Invalid or missing API token"}}))
            |> halt()
        end
    end
  end

  defp configured_token do
    Config.settings!().server.api_token
  rescue
    _error -> nil
  end

  defp get_bearer_token(conn) do
    case get_req_header(conn, "authorization") do
      ["Bearer " <> token] -> {:ok, token}
      _ -> :error
    end
  end
end
