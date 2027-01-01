require "spec"
require "../src/zstd"

LEVELS = [Zstd::Level::None, Zstd::Level::Fast, Zstd::Level::Default]

ZSTD_TOOL = Process.find_executable("zstd") || ""

class Lcg
  def initialize(@state : UInt32)
  end

  def next : UInt32
    @state = @state &* 1664525_u32 &+ 1013904223_u32
    @state >> 8
  end
end

def random_bytes(size : Int32, seed : UInt32 = 1_u32) : Bytes
  rng = Lcg.new(seed)
  Bytes.new(size) { rng.next.to_u8! }
end

# Words from a small vocabulary: compressible, with matches at many distances.
def text_bytes(size : Int32, seed : UInt32 = 1_u32) : Bytes
  rng = Lcg.new(seed)
  words = %w(the quick brown fox jumps over lazy dog zstandard frame crystal stream window huffman lorem ipsum 0123456789)
  io = IO::Memory.new(size + 16)
  while io.bytesize < size
    io << words[rng.next % words.size]
    io << (rng.next % 9 == 0 ? '\n' : ' ')
  end
  io.to_slice[0, size]
end

# Random bytes drawn from few symbols, with occasional long runs and far
# back-references.
def mixed_bytes(size : Int32, seed : UInt32 = 1_u32) : Bytes
  rng = Lcg.new(seed)
  data = Bytes.new(size)
  i = 0
  while i < size
    case rng.next % 8
    when 0
      count = Math.min(rng.next.to_i32 % 600 + 1, size - i)
      data[i, count].fill((rng.next % 4).to_u8!)
      i += count
    when 1, 2
      if i > 0
        distance = rng.next.to_i32 % Math.min(i, 300_000) + 1
        count = Math.min(rng.next.to_i32 % 300 + 3, size - i)
        count.times { |k| data[i + k] = data[i + k - distance] }
        i += count
        next
      end
      data[i] = rng.next.to_u8!
      i += 1
    else
      count = Math.min(rng.next.to_i32 % 20 + 1, size - i)
      count.times { |k| data[i + k] = (rng.next % 24 + 97).to_u8! }
      i += count
    end
  end
  data
end

def samples : Array(Bytes)
  [
    Bytes.empty,
    "a".to_slice,
    "hello, hello, hello, hello".to_slice,
    Bytes.new(70_000, 0x41_u8),
    Bytes.new(300_000),
    random_bytes(1),
    random_bytes(100_000, 5_u32),
    random_bytes(131_072, 6_u32),
    text_bytes(250_000, 2_u32),
    text_bytes(131_073, 4_u32),
    mixed_bytes(1_500_000, 3_u32),
    (0..255).map(&.to_u8).to_a.to_unsafe.to_slice(256).dup,
  ]
end

def hex(string : String) : Bytes
  string.delete(' ').hexbytes
end

def le32(value : UInt32) : Bytes
  Bytes[value.to_u8!, (value >> 8).to_u8!, (value >> 16).to_u8!, (value >> 24).to_u8!]
end

# A frame without content size or checksum around the given blocks.
def frame(blocks : Bytes, window : UInt8 = 0x38_u8) : Bytes
  hex("28 b5 2f fd 00") + Bytes[window] + blocks
end

def block(type : Int32, size : Int32, last : Bool, content : Bytes = Bytes.empty) : Bytes
  header = (last ? 1 : 0) | (type << 1) | (size << 3)
  Bytes[header.to_u8!, (header >> 8).to_u8!, (header >> 16).to_u8!] + content
end

def read_in_chunks(data : Bytes, chunk : Int32) : Bytes
  reader = Zstd::Reader.new(IO::Memory.new(data))
  io = IO::Memory.new
  buffer = Bytes.new(chunk)
  while (count = reader.read(buffer)) > 0
    io.write(buffer[0, count])
  end
  io.to_slice
end

def system_zstd(args : Array(String), input : Bytes) : Bytes
  output = IO::Memory.new
  status = Process.run(ZSTD_TOOL, ["-q", "-c"] + args, input: IO::Memory.new(input), output: output)
  raise "zstd #{args.join(' ')} failed" unless status.success?
  output.to_slice
end
