require "./zstd/common"
require "./zstd/xxh64"
require "./zstd/reader"
require "./zstd/writer"

# Zstandard (RFC 8878).
module Zstd
  # Read from shard.yml at compile time.
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}

  # Compresses *data* into one frame that carries its content size. With
  # `checksum`, it also carries a checksum of the content, which readers
  # verify.
  def self.compress(data : Bytes, level : Level = Level::Default, checksum : Bool = true) : Bytes
    io = IO::Memory.new(data.size // 2 + 64)
    Writer.compress(io.as(IO), data, level, checksum)
    io.to_slice
  end

  def self.compress(data : String, level : Level = Level::Default, checksum : Bool = true) : Bytes
    compress(data.to_slice, level, checksum)
  end

  # Decompresses every frame of *data*. `max_bytes` caps the total output
  # size (0 means no cap); exceeding it raises `Zstd::LimitError`.
  def self.decompress(data : Bytes, max_bytes : Int64 = 0_i64) : Bytes
    Reader.new(data, max_bytes).decompress_all
  end
end
