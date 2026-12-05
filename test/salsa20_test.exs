defmodule Salsa20Test do
  use ExUnit.Case
  doctest Salsa20
  import Salsa20

  test "single crypt" do
    k = "this is 32 bytes long as our key"
    v = "8B nonce"

    encrypted = crypt("secret message", k, v)

    assert encrypted == <<91, 209, 80, 89, 195, 39, 221, 94, 63, 143, 193, 245, 205, 14>>
    assert encrypted |> crypt(k, v) == "secret message"
  end

  test "stream crypt" do
    k = "this is 32 bytes long as our key"
    v = "8B nonce"

    {s, p} = crypt_bytes("sec", {k, v, 0, ""}, [])
    {full_message, _} = crypt_bytes("ret message", p, [s])

    assert full_message == <<91, 209, 80, 89, 195, 39, 221, 94, 63, 143, 193, 245, 205, 14>>
  end

  # The block counter enters the hash as a little-endian 64-bit integer.
  # Encoding it big-endian and padding on the right happens to agree for
  # any one-byte counter, so those blocks cannot tell the two apart; these
  # vectors, from libsodium's crypto_stream_salsa20_xor_ic, pin the bytes
  # at the counters where the encodings diverge.
  @key <<1, 0::unit(8)-size(30), 2>>
  @nonce <<3, 0::unit(8)-size(6), 4>>
  @counter_vectors [
    {0,
     ~c"adb55be00a0c0327efdd55277d76469fb2ea2ab6a64ffd9d85199def3ed464e61de3fe275a750388d1292dca4db35c763e9b241626757fb5178dc90d0c1f020e"},
    {256,
     ~c"19de7b78a8dc21348a3961b9de9012eae01a72a007705728d5b9cccc962e444ce83fe67b0f33437c07cbf532a3678bc8c0714bccb18d5fafbcfbac9ba1e0cbdf"},
    {65536,
     ~c"11ed812feceeb9ce60b33452933de6218f7232e2fac230268ab730132ff31edd193bfb482072a011795b898aed3fc11a0a4e0dd7ad9c37d75a8c5107c115923c"},
    {4_294_967_296,
     ~c"249a7be65645e42037988ae9c0b32b1e8296083999ec13604baecc2f94a8764193ec700b80105f540ef3eb4424bb9bab0b32e8bc3a8df7a98ba4b6de7ded62c7"},
    {4_294_967_297,
     ~c"cbd5f9664bb36d32200be0fd73725befd5dbbc7e15a241d76516c636df5797222acc2e337d633db7e56c72173b8aa179f0fe796b1da1910da6a03b96cba1b517"}
  ]

  test "block counter is little-endian" do
    for {block, hex} <- @counter_vectors do
      assert crypt(<<0::64-unit(8)>>, @key, @nonce, block) ==
               Base.decode16!(List.to_string(hex), case: :lower),
             "wrong keystream at block #{block}"
    end
  end

  test "streaming crosses the block-256 boundary" do
    # 16384 bytes is exactly 256 blocks, so this message's last bytes
    # come from the counter the old encoding got wrong.
    message = :crypto.strong_rand_bytes(16_500)
    assert message |> crypt(@key, @nonce) |> crypt(@key, @nonce) == message

    {whole, _} = crypt_bytes(message, {@key, @nonce, 0, ""}, [])
    assert whole == crypt(message, @key, @nonce)

    # resume streaming from block 256, as a session would
    {first, params} = crypt_bytes(binary_part(message, 0, 16_384), {@key, @nonce, 0, ""}, [])
    {rest, _} = crypt_bytes(binary_part(message, 16_384, byte_size(message) - 16_384), params, [])
    assert first <> rest == whole
  end

  # One nonce covers 2^70 bytes, which is 2^64 blocks of 64 bytes. Beyond
  # that the keystream repeats, so a counter out of range must be refused
  # rather than truncated: <<n::64-little>> would happily wrap a negative
  # or oversized n and hand back the wrong keystream.
  @max_block 18_446_744_073_709_551_615
  test "a negative start block raises instead of wrapping" do
    assert_raise FunctionClauseError, fn -> crypt("m", @key, @nonce, -1) end
    assert_raise FunctionClauseError, fn -> crypt("m", @key, @nonce, -@max_block - 2) end
  end

  test "a start block past the limit raises" do
    assert_raise FunctionClauseError, fn -> crypt("m", @key, @nonce, @max_block + 1) end
    assert_raise FunctionClauseError, fn -> crypt("m", @key, @nonce, @max_block + 2) end
  end

  test "the last legal block still works" do
    assert byte_size(crypt("m", @key, @nonce, @max_block)) == 1
  end

  test "streaming refuses to run past the last block" do
    # 64 bytes is exactly the last block: fine
    assert byte_size(crypt(:crypto.strong_rand_bytes(64), @key, @nonce, @max_block)) == 64

    # one byte more needs a block past the limit
    assert_raise FunctionClauseError, fn ->
      crypt(:crypto.strong_rand_bytes(65), @key, @nonce, @max_block)
    end

    # and the same held through crypt_bytes, including leftover keystream
    # from the last block, which remains usable
    assert {_, _} = crypt_bytes("x", {@key, @nonce, @max_block + 1, <<1, 2, 3>>}, [])

    assert_raise FunctionClauseError, fn ->
      {_first, params} =
        crypt_bytes(:crypto.strong_rand_bytes(64), {@key, @nonce, @max_block, ""}, [])

      crypt_bytes("x", params, [])
    end
  end

  # Every shape of iodata must produce the bytes its flattened form would.
  @iodata_forms [
    {"whole binary", ["attack at dawn"], "attack at dawn"},
    {"split", ["attack ", "at ", "dawn"], "attack at dawn"},
    {"mixed", [<<"attack">>, [97, 116], ?\s, "dawn"], "attack" <> "at" <> " " <> "dawn"},
    {"deeply nested", [[[[["attack"]], [" at "]], ["dawn"]]], "attack at dawn"},
    {"improper", ["attack at " | "dawn"], "attack at dawn"},
    {"charlist", ~c"attack at dawn", "attack at dawn"},
    {"byte list", [97, 98], "ab"},
    {"empty list", [], ""},
    {"empty binary", <<>>, ""}
  ]

  test "iodata messages match their flattened form" do
    for {label, iodata, flat} <- @iodata_forms do
      assert crypt(iodata, @key, @nonce) == crypt(flat, @key, @nonce), label
    end
  end

  test "round trip through iodata returns the flattened message" do
    for {label, iodata, flat} <- @iodata_forms do
      assert crypt(crypt(iodata, @key, @nonce), @key, @nonce) == flat, label
    end
  end

  test "crypt_bytes accepts iodata chunks" do
    {a, p} = crypt_bytes(["attack "], {@key, @nonce, 0, ""}, [])
    {b, _} = crypt_bytes([<<"at ">>, ~c"dawn"], p, [])
    assert a <> b == crypt("attack at dawn", @key, @nonce)
  end

  test "iodata still works with a start block" do
    assert crypt(["attack ", "dawn"], @key, @nonce, 5) == crypt("attack dawn", @key, @nonce, 5)
  end

  test "non-iodata messages are rejected" do
    for bad <- [:foo, 1.5, nil, %{}, 42] do
      assert_raise FunctionClauseError, fn -> crypt(bad, @key, @nonce) end
    end

    # a list that is not valid iodata fails in iodata conversion
    assert_raise ArgumentError, fn -> crypt([1, :bad], @key, @nonce) end
  end
end
