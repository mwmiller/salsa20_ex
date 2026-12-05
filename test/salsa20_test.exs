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
end
