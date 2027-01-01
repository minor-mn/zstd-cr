# zstd-cr

Pure Crystal Zstandard (RFC 8878) and XXH64 implementation with no libzstd or external dependencies.

## Installation

```yaml
dependencies:
  zstd:
    github: minor-mn/zstd-cr
```

## Usage

### One-shot compression and decompression

```crystal
require "zstd"

packed = Zstd.compress("hello world")
Zstd.decompress(packed) # => Bytes[...]

# Levels: :none, :fast, :default
fast = Zstd.compress(bytes, level: :fast, checksum: false)

# Cap output size (raises Zstd::LimitError when exceeded; 0 means unlimited)
Zstd.decompress(packed, max_bytes: 10_i64 << 20)
```

### Streaming IO

```crystal
require "zstd"

Zstd::Writer.open(io, level: :default) do |writer|
  writer << "chunk 1"
  writer.flush
  writer << "chunk 2"
end

Zstd::Reader.open(io, max_bytes: 64_i64 << 20) do |reader|
  reader.gets_to_end
end
```

Reusing buffers across multiple streams:

```crystal
writer = Zstd::Writer.new(io1, level: :fast)
writer << "first frame"
writer.close

writer.reset(io2)
writer << "second frame"
writer.close

reader = Zstd::Reader.new(packed1)
reader.gets_to_end

reader.reset(io2)
reader.gets_to_end
```

### XXH64 only

Requiring zstd/xxh64 loads XXH64 without the compression code.

```crystal
require "zstd/xxh64"

Zstd::XXH64.checksum("abc")          # => 0x44BC2CF5AD770999_u64
Zstd::XXH64.checksum(bytes, 42_u64)  # custom seed

hash = Zstd::XXH64.new
hash.update(header)
hash.update(body)
hash.value
hash.reset
```
