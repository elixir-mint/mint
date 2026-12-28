defmodule Mint.ParsingToolsTest do
  use ExUnit.Case, async: true

  import Mint.ParsingTools

  test "only_digits?/1" do
    assert only_digits?("0")
    assert only_digits?("1234567890")

    refute only_digits?("")
    refute only_digits?("+1")
    refute only_digits?("-1")
    refute only_digits?("1a")
    refute only_digits?(" 1")
    refute only_digits?("1 ")
  end

  test "parse_content_length/1" do
    assert parse_content_length("0") == {:ok, 0}
    assert parse_content_length("00") == {:ok, 0}
    assert parse_content_length("100") == {:ok, 100}
    assert parse_content_length("18446744073709551615") == {:ok, 0xFFFFFFFFFFFFFFFF}
    assert parse_content_length(String.duplicate("0", 20)) == {:ok, 0}

    for invalid <- [
          "",
          "+1",
          "-1",
          "1a",
          " 1",
          "1 ",
          "18446744073709551616",
          "99999999999999999999",
          "018446744073709551615",
          String.duplicate("0", 21),
          String.duplicate("9", 250_000),
          String.duplicate("9", 1_300_000)
        ] do
      assert parse_content_length(invalid) == {:error, {:invalid_content_length_header, invalid}}
    end
  end
end
