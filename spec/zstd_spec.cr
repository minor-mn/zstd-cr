require "./spec_helper"

private MIXED = "a" * 20 + "b" * 20 + "abc" * 30 + String.new(Bytes.new(64, &.to_u8)) * 2 + "the quick brown fox jumps over the lazy dog " * 3

# Frames made by zstd 1.5 (`-19` unless noted).
private HELLO    = "28b52ffd045829000068656c6c6fa36d9f88"
private EMPTY    = "28b52ffd240001000099e9d851"
private MIXED_19 = "28b52ffd0468150400d4066162616263000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f74686520717569636b2062726f776e20666f78206a756d7073206f766572206c617a7920646f67200600f5d49c855a0e74089221dde4402209b80233f35782"
# 300000 times "A" at level 3: RLE blocks and a compressed block.
private RUN = "28b52ffd04585400001041410100fbff39c00202001041039f044178a4f12f"
# 400 Greek letter names (2292 bytes): Huffman literals with an
# FSE-compressed tree, and FSE-compressed sequence tables.
private WORDS = "28b52ffd04683d0b0052040c0fd0e7655f89886622b95f020002c701aff7e616ddd6cd57f0deecde2d22e5c4316e5dc1dd229a39125de2180c44f70180a6a8818f4bfb1d2002621032330f118c3104a48018554aa4ad760365e8f798c7b19aec4571a18663477e494272c24a61200cdfbb03049a1a005a46a1b9a018cd52e891466771fbed03c2112a2df1dadb8c74c09368533938a8485038954c3650b4a70fd6e8d6d8f8035f624b4885abee73654ae85ab7624283f027d2c9447cc5ca80880ef9cac006b273ee78bb8a2b709cf058ff9ca3f071ac8b82b711de26f6ebc43cad1ba04a269e5cfd3f8b633c5a65fc35d24a206aae307daa604ceee4788494202598835e090cad238ffbc3fa1436369d5b047d61e0e38a4cc06c31672cf9454d3a4273bff4c369ab8b449d4aa4675d0a1627b80dfe7e73b93052412d6ca60cc3dce23533dc6ed04b81b9d2cb50aa2b5bb3c034452de7cf363c553f651418464b1b5769a74d08e0079140711c0581ab02f8201c44"

private def zstd_error(data : Bytes, message : String)
  expect_raises(Zstd::Error, message) { Zstd.decompress(data) }
  expect_raises(Zstd::Error, message) { read_in_chunks(data, 100) }
end

describe Zstd do
  describe ".decompress" do
    it "decodes frames made by zstd" do
      Zstd.decompress(hex(HELLO)).should eq("hello".to_slice)
      Zstd.decompress(hex(EMPTY)).should eq(Bytes.empty)
      Zstd.decompress(hex(MIXED_19)).should eq(MIXED.to_slice)
      Zstd.decompress(hex(RUN)).should eq(Bytes.new(300_000, 0x41_u8))
      words = Zstd.decompress(hex(WORDS))
      words.size.should eq(2292)
      String.new(words).split(' ').all? { |word| word.in?("alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta") }.should be_true
    end

    it "decodes raw and RLE blocks, and frames without a checksum" do
      blocks = block(0, 3, false, "abc".to_slice) + block(1, 5, false, "x".to_slice) + block(0, 0, true)
      Zstd.decompress(frame(blocks)).should eq("abcxxxxx".to_slice)
      read_in_chunks(frame(blocks), 3).should eq("abcxxxxx".to_slice)
    end

    it "decodes concatenated frames and skips skippable ones" do
      skip = hex("50 2a 4d 18 03 00 00 00 01 02 03")
      other = hex("5f 2a 4d 18 00 00 00 00")
      data = skip + hex(HELLO) + other + hex(MIXED_19) + hex(EMPTY) + skip
      expected = ("hello" + MIXED).to_slice
      Zstd.decompress(data).should eq(expected)
      read_in_chunks(data, 7).should eq(expected)
      Zstd.decompress(skip).should eq(Bytes.empty)
      Zstd.decompress(Bytes.empty).should eq(Bytes.empty)
    end

    it "rejects corrupt and unsupported input" do
      zstd_error("not zstd at all".to_slice, "Invalid zstd magic number")
      zstd_error(hex(HELLO)[0, 10], "Unexpected end of zstd stream")
      zstd_error(hex(HELLO)[0, 2], "Unexpected end of zstd stream")
      zstd_error(hex(HELLO)[0, 14], "Unexpected end of zstd stream")
      zstd_error(hex("50 2a 4d 18 09 00 00 00 01"), "Unexpected end of zstd stream")
      zstd_error(hex(HELLO) + Bytes[1], "Unexpected end of zstd stream")

      bad = hex(HELLO)
      bad[11] ^= 1
      zstd_error(bad, "zstd content checksum mismatch")
      # Dictionary ID 1.
      zstd_error(hex("28 b5 2f fd 01 38 01") + block(0, 0, true), "zstd dictionaries are not supported")
      zstd_error(hex("28 b5 2f fd 08 38") + block(0, 0, true), "Reserved bit set in zstd frame header")
      zstd_error(frame(block(3, 0, true)), "Reserved zstd block type")
      # A block larger than the 1KiB window.
      zstd_error(frame(block(0, 1025, true, Bytes.new(1025)), 0_u8), "zstd block is too large")
      # Content size 5, but 3 or 6 bytes of content.
      zstd_error(hex("28 b5 2f fd 20 05") + block(0, 3, true, "abc".to_slice), "zstd frame is smaller than its content size")
      zstd_error(hex("28 b5 2f fd 20 05") + block(1, 6, true, "a".to_slice), "zstd block is too large")
      zstd_error(hex("28 b5 2f fd 00 38") + block(2, 1, true, Bytes[0]), "Corrupt zstd block")
    end

    it "refuses matches from before the window" do
      # A 1KiB window, 2KiB of content, then one match of 3 bytes.
      data = random_bytes(2048, 5_u32)
      head = block(0, 1024, false, data[0, 1024]) + block(0, 1024, false, data[1024, 1024])
      near = hex("00 01 54 00 0a 00 03 04")
      good = frame(head + block(2, near.size, true, near), 0_u8)
      expected = data + data[1024, 3]
      Zstd.decompress(good).should eq(expected)
      [1, 100, 5000].each { |chunk| read_in_chunks(good, chunk).should eq(expected) }
      # Offsets 1025 and 2048.
      ["00 01 54 00 0a 00 04 04", "00 01 54 00 0b 00 03 08"].each do |far|
        bad = frame(head + block(2, 8, true, hex(far)), 0_u8)
        expect_raises(Zstd::Error, "Corrupt zstd block") { Zstd.decompress(bad) }
        [1, 100, 5000].each do |chunk|
          expect_raises(Zstd::Error, "Corrupt zstd block") { read_in_chunks(bad, chunk) }
        end
      end
    end

    it "wants at least 6 literals in 4 Huffman streams" do
      # Two symbols of weight 1, then 4 streams of 2, 2, 2 and 0 symbols.
      six = hex("66 00 03 80 10 01 00 01 00 01 00 04 04 04 01 00")
      Zstd.decompress(frame(block(2, six.size, true, six))).should eq(Bytes.new(6))
      read_in_chunks(frame(block(2, six.size, true, six)), 100).should eq(Bytes.new(6))
      # 4 streams of 1 symbol each, and of 1, 1, 1 and 0 symbols.
      four = hex("46 00 03 80 10 01 00 01 00 01 00 02 02 02 02 00")
      zstd_error(frame(block(2, four.size, true, four)), "Corrupt zstd block")
      three = hex("36 00 03 80 10 01 00 01 00 01 00 02 02 02 01 00")
      zstd_error(frame(block(2, three.size, true, three)), "Corrupt zstd block")
    end

    it "never fails in any other way on damaged frames" do
      rng = Lcg.new(99_u32)
      [hex(MIXED_19), hex(WORDS), hex(RUN), Zstd.compress(text_bytes(5000, 8_u32), :fast), Zstd.compress(mixed_bytes(40_000, 8_u32), checksum: false)].each do |good|
        400.times do
          bad = good.dup
          (rng.next % 3 + 1).times { bad[rng.next % bad.size] = rng.next.to_u8! }
          bad = bad[0, rng.next % bad.size] if rng.next % 10 == 0
          begin
            Zstd.decompress(bad, 1_i64 << 22)
          rescue Zstd::Error
          end
          begin
            read_in_chunks(bad, 4096)
          rescue Zstd::Error
          end
        end
      end
    end

    it "enforces max_bytes" do
      data = hex(MIXED_19)
      Zstd.decompress(data, MIXED.bytesize.to_i64).should eq(MIXED.to_slice)
      expect_raises(Zstd::LimitError) { Zstd.decompress(data, MIXED.bytesize.to_i64 - 1) }
      expect_raises(Zstd::LimitError) { Zstd::Reader.new(IO::Memory.new(data), max_bytes: 10_i64).gets_to_end }
      # Over several frames, with and without a content size.
      twice = data + frame(block(1, 100, true, "x".to_slice))
      Zstd.decompress(twice, MIXED.bytesize.to_i64 + 100).size.should eq(MIXED.bytesize + 100)
      expect_raises(Zstd::LimitError) { Zstd.decompress(twice, MIXED.bytesize.to_i64 + 99) }
      expect_raises(Zstd::LimitError) { Zstd::Reader.new(twice, MIXED.bytesize.to_i64 + 99).gets_to_end }
      expect_raises(ArgumentError) { Zstd.decompress(data, -1_i64) }
    end

    it "does not trust a forged content size" do
      # Claims 1GiB, holds 3 bytes.
      forged = hex("28 b5 2f fd 80 38 00 00 00 40") + block(0, 3, true, "abc".to_slice)
      zstd_error(forged, "zstd frame is smaller than its content size")
      # A window of 1GiB is only refused where it would be allocated.
      huge = hex("28 b5 2f fd 00 a0") + block(0, 3, true, "abc".to_slice)
      Zstd.decompress(huge).should eq("abc".to_slice)
      expect_raises(Zstd::Error, "zstd window is too large") { read_in_chunks(huge, 10) }
    end
  end

  describe ".compress" do
    it "round-trips at every level" do
      samples.each do |sample|
        LEVELS.each do |level|
          packed = Zstd.compress(sample, level)
          Zstd.decompress(packed).should eq(sample)
          read_in_chunks(packed, 1000).should eq(sample)
          Zstd.decompress(Zstd.compress(sample, level, checksum: false)).should eq(sample)
        end
      end
      Zstd.decompress(Zstd.compress("string input")).should eq("string input".to_slice)
    end

    it "writes the same small frames as zstd" do
      Zstd.compress("").should eq(hex(EMPTY))
      Zstd.compress("hello").should eq(hex("28b52ffd240529000068656c6c6fa36d9f88"))
      Zstd.compress("hello", checksum: false).should eq(hex("28b52ffd200529000068656c6c6f"))
    end

    it "compresses" do
      text = text_bytes(250_000, 2_u32)
      fast = Zstd.compress(text, :fast).size
      default = Zstd.compress(text, :default).size
      fast.should be < text.size // 3
      default.should be < fast
      Zstd.compress(text, :none).size.should be > text.size
      Zstd.compress(Bytes.new(1_000_000)).size.should be < 100
      Zstd.compress(random_bytes(200_000)).size.should be < 200_000 + 32
    end
  end
end

describe Zstd::Writer do
  it "round-trips whatever the write sizes" do
    data = mixed_bytes(700_000, 12_u32)
    LEVELS.each do |level|
      [1, 100, 4096, 131_072, 131_073, 700_000].each do |chunk|
        next if chunk == 1 && !level.fast?
        io = IO::Memory.new
        Zstd::Writer.open(io, level) do |zstd|
          pos = 0
          while pos < data.size
            count = Math.min(chunk, data.size - pos)
            zstd.write(data[pos, count])
            pos += count
          end
        end
        Zstd.decompress(io.to_slice).should eq(data)
      end
    end
  end

  it "keeps matching across a sliding window" do
    # More than the buffer holds, with matches further back than a block.
    data = mixed_bytes(6_000_000, 21_u32)
    [Zstd::Level::Fast, Zstd::Level::Default].each do |level|
      io = IO::Memory.new
      Zstd::Writer.open(io, level) { |zstd| zstd.write(data) }
      io.bytesize.should be < data.size // 2
      Zstd.decompress(io.to_slice).should eq(data)
      read_in_chunks(io.to_slice, 50_000).should eq(data)
    end
  end

  it "starts a new frame on reset" do
    first = text_bytes(30_000, 3_u32)
    second = mixed_bytes(3_000_000, 4_u32)
    LEVELS.each do |level|
      io = IO::Memory.new
      writer = Zstd::Writer.new(io, level)
      writer.write(first)
      writer.close
      one = io.to_slice.dup

      # Whatever was not closed is gone.
      writer.reset(io)
      writer.write(second[0, 1000])
      io = IO::Memory.new
      writer.reset(io)
      writer.closed?.should be_false
      writer.write(first)
      writer.close
      io.to_slice.should eq(one)

      # More than the buffer holds, so the window slides after a reset.
      io = IO::Memory.new
      writer.reset(io)
      writer.write(second)
      writer.close
      Zstd.decompress(io.to_slice).should eq(second)
      io.bytesize.should be < second.size * 3 // 4 unless level.none?
    end
  end

  it "does not match into earlier frames however often it is reset" do
    # Enough resets for the positions to start over.
    data = text_bytes(2_000, 8_u32)
    {Zstd::Level::Fast => 2200, Zstd::Level::Default => 600}.each do |level, times|
      expected = Zstd.compress(data, level)
      io = IO::Memory.new
      writer = Zstd::Writer.new(io, level)
      sizes = Set(Int32).new
      times.times do |i|
        io.clear
        writer.reset(io)
        # Now and then a frame that is not the same as the one before.
        chunk = i % 7 == 0 ? data[i % 100, 1500] : data
        writer.write(chunk)
        writer.close
        Zstd.decompress(io.to_slice).should eq(chunk)
        sizes << io.bytesize if chunk.size == data.size
      end
      sizes.size.should eq(1)
      sizes.first.should be_close(expected.size, 8)
    end
  end

  it "makes everything written decodable on flush" do
    io = IO::Memory.new
    writer = Zstd::Writer.new(io, :fast)
    writer.flush
    io.bytesize.should eq(6)
    total = ""
    5.times do |i|
      part = "part #{i} " * (i * 40 + 1)
      writer << part
      writer.flush
      total += part
      Zstd::Reader.new(io.to_slice).read_string(total.bytesize).should eq(total)
    end
    writer.close
    writer.closed?.should be_true
    Zstd.decompress(io.to_slice).should eq(total.to_slice)

    # Each flushed piece can be read before the next one is written.
    pipe = IO::Memory.new
    writer = Zstd::Writer.new(pipe)
    reader = Zstd::Reader.new(pipe)
    read_pos = 0
    3.times do |i|
      part = "piece #{i}, " * 500
      writer << part
      writer.flush
      write_pos = pipe.pos
      pipe.pos = read_pos
      buffer = Bytes.new(part.bytesize)
      reader.read_fully(buffer)
      String.new(buffer).should eq(part)
      read_pos = pipe.pos
      pipe.pos = write_pos
    end
  end

  it "closes once and refuses to write afterwards" do
    io = IO::Memory.new
    writer = Zstd::Writer.new(io, sync_close: true)
    writer << "abc"
    writer.close
    writer.close
    io.closed?.should be_true
    expect_raises(IO::Error, "Closed stream") { writer << "more" }
    expect_raises(IO::Error) { Zstd::Writer.new(IO::Memory.new).read(Bytes.new(1)) }
  end
end

describe Zstd::Reader do
  it "reads the exact sizes asked for" do
    data = text_bytes(400_000, 31_u32)
    reader = Zstd::Reader.new(IO::Memory.new(Zstd.compress(data)))
    first = Bytes.new(150_000)
    reader.read_fully(first)
    first.should eq(data[0, 150_000])
    rest = Bytes.new(250_000)
    reader.read_fully(rest)
    rest.should eq(data[150_000, 250_000])
    reader.read(Bytes.new(10)).should eq(0)
    reader.read(Bytes.new(10)).should eq(0)
  end

  it "can be reset and reads from bytes as well" do
    first = Zstd.compress("first stream")
    second = Zstd.compress("second stream")
    reader = Zstd::Reader.new(first)
    reader.gets_to_end.should eq("first stream")
    reader.reset(IO::Memory.new(second))
    reader.gets_to_end.should eq("second stream")
    reader.reset(first)
    reader.gets_to_end.should eq("first stream")
  end

  it "closes the underlying IO with sync_close" do
    io = IO::Memory.new(Zstd.compress("abc"))
    Zstd::Reader.open(io, sync_close: true) { |zstd| zstd.gets_to_end.should eq("abc") }
    io.closed?.should be_true
    reader = Zstd::Reader.new(IO::Memory.new(Zstd.compress("abc")))
    reader.close
    expect_raises(IO::Error, "Closed stream") { reader.read(Bytes.new(1)) }
    expect_raises(IO::Error) { Zstd::Reader.new(Bytes.empty).write(Bytes.new(1)) }
  end

  it "keeps failing after an error" do
    bad = hex(HELLO)
    bad[11] ^= 1
    reader = Zstd::Reader.new(IO::Memory.new(bad))
    expect_raises(Zstd::Error, "zstd content checksum mismatch") { reader.gets_to_end }
    expect_raises(Zstd::Error, "Corrupt zstd stream") { reader.gets_to_end }
  end

  it "slides a window that is smaller than the content" do
    # Streamed frames have no content size, so the reader works within the
    # window and moves it as the buffer fills up.
    data = mixed_bytes(9_000_000, 41_u32)
    io = IO::Memory.new
    Zstd::Writer.open(io, :fast) { |zstd| zstd.write(data) }
    read_in_chunks(io.to_slice, 300_000).should eq(data)
  end
end

if ZSTD_TOOL.empty?
  pending "interoperates with the zstd tool (not installed)"
else
  describe "zstd tool" do
    it "decodes what this shard writes" do
      samples.each do |sample|
        LEVELS.each do |level|
          system_zstd(["-d"], Zstd.compress(sample, level)).should eq(sample)
          io = IO::Memory.new
          Zstd::Writer.open(io, level) do |zstd|
            sample.each_slice(50_000) do |part|
              zstd.write(Slice.new(part.to_unsafe, part.size))
              zstd.flush if part.size.odd?
            end
          end
          system_zstd(["-d"], io.to_slice).should eq(sample)
        end
      end
    end

    it "writes what this shard decodes" do
      samples.each do |sample|
        [["-1"], ["-3"], ["-9"], ["-19"], ["--ultra", "-22"], ["--fast=3"], ["-5", "--no-check"], ["-7", "--long=27"]].each do |args|
          packed = system_zstd(args, sample)
          Zstd.decompress(packed).should eq(sample)
          read_in_chunks(packed, 30_000).should eq(sample)
        end
      end
    end
  end
end
