defmodule Mint.ParsingTools do
  @moduledoc false

  # Bound the parse work and keep content-length within an unsigned 64-bit value
  # (20 decimal digits, matching the 64-bit bound on chunk sizes).
  @max_content_length 0xFFFFFFFFFFFFFFFF
  @max_content_length_digits 20

  @spec only_digits?(binary()) :: boolean()
  def only_digits?(<<char>>) when char in ?0..?9, do: true
  def only_digits?(<<char, rest::binary>>) when char in ?0..?9, do: only_digits?(rest)
  def only_digits?(_other), do: false

  @spec parse_content_length(binary()) ::
          {:ok, non_neg_integer()} | {:error, {:invalid_content_length_header, binary()}}
  def parse_content_length(string) when byte_size(string) in 1..@max_content_length_digits do
    if only_digits?(string) do
      value = String.to_integer(string)

      if value <= @max_content_length do
        {:ok, value}
      else
        {:error, {:invalid_content_length_header, string}}
      end
    else
      {:error, {:invalid_content_length_header, string}}
    end
  end

  def parse_content_length(string) do
    {:error, {:invalid_content_length_header, string}}
  end
end
