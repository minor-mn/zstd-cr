module Zstd
  # XXH64, the checksum of zstd frames (its low 32 bits).
  #
  # ```
  # Zstd::XXH64.checksum("abc") # => 0x44BC2CF5AD770999
  # ```
  #
  # The struct itself is a streaming state that lives on the stack:
  #
  # ```
  # hash = Zstd::XXH64.new
  # hash.update(header)
  # hash.update(body)
  # hash.value
  # ```
  struct XXH64
    private P1 = 0x9E3779B185EBCA87_u64
    private P2 = 0xC2B2AE3D27D4EB4F_u64
    private P3 = 0x165667B19E3779F9_u64
    private P4 = 0x85EBCA77C2B2AE63_u64
    private P5 = 0x27D4EB2F165667C5_u64

    @seed : UInt64
    @v1 : UInt64
    @v2 : UInt64
    @v3 : UInt64
    @v4 : UInt64
    @total : UInt64 = 0_u64
    # Input not yet folded into the accumulators (fewer than 32 bytes).
    @buffer : StaticArray(UInt8, 32) = StaticArray(UInt8, 32).new(0_u8)
    @buffered : Int32 = 0

    def initialize(@seed : UInt64 = 0_u64)
      @v1 = @seed &+ P1 &+ P2
      @v2 = @seed &+ P2
      @v3 = @seed
      @v4 = @seed &- P1
    end

    def self.checksum(data : Bytes, seed : UInt64 = 0_u64) : UInt64
      hash = new(seed)
      hash.update(data)
      hash.value
    end

    def self.checksum(data : String, seed : UInt64 = 0_u64) : UInt64
      checksum(data.to_slice, seed)
    end

    def reset : Nil
      @v1 = @seed &+ P1 &+ P2
      @v2 = @seed &+ P2
      @v3 = @seed
      @v4 = @seed &- P1
      @total = 0_u64
      @buffered = 0
    end

    def update(data : String) : Nil
      update(data.to_slice)
    end

    def update(data : Bytes) : Nil
      ptr = data.to_unsafe
      len = data.size
      @total &+= len.to_u64!
      buffer = pointerof(@buffer).as(UInt8*)
      if @buffered &+ len < 32
        ptr.copy_to(buffer + @buffered, len)
        @buffered &+= len
        return
      end

      v1 = @v1
      v2 = @v2
      v3 = @v3
      v4 = @v4
      if @buffered > 0
        fill = 32 &- @buffered
        ptr.copy_to(buffer + @buffered, fill)
        v1 = round(v1, le64(buffer))
        v2 = round(v2, le64(buffer + 8))
        v3 = round(v3, le64(buffer + 16))
        v4 = round(v4, le64(buffer + 24))
        ptr += fill
        len &-= fill
        @buffered = 0
      end
      while len >= 32
        v1 = round(v1, le64(ptr))
        v2 = round(v2, le64(ptr + 8))
        v3 = round(v3, le64(ptr + 16))
        v4 = round(v4, le64(ptr + 24))
        ptr += 32
        len &-= 32
      end
      @v1 = v1
      @v2 = v2
      @v3 = v3
      @v4 = v4
      ptr.copy_to(buffer, len)
      @buffered = len
    end

    # The hash of everything given to `update` so far.
    def value : UInt64
      if @total >= 32
        h = @v1.rotate_left(1) &+ @v2.rotate_left(7) &+ @v3.rotate_left(12) &+ @v4.rotate_left(18)
        h = merge(h, @v1)
        h = merge(h, @v2)
        h = merge(h, @v3)
        h = merge(h, @v4)
      else
        h = @seed &+ P5
      end
      h &+= @total

      ptr = pointerof(@buffer).as(UInt8*)
      len = @buffered
      while len >= 8
        h ^= round(0_u64, le64(ptr))
        h = h.rotate_left(27) &* P1 &+ P4
        ptr += 8
        len &-= 8
      end
      if len >= 4
        word = uninitialized UInt32
        ptr.copy_to(pointerof(word).as(UInt8*), 4)
        h ^= word.to_u64! &* P1
        h = h.rotate_left(23) &* P2 &+ P3
        ptr += 4
        len &-= 4
      end
      while len > 0
        h ^= ptr.value.to_u64! &* P5
        h = h.rotate_left(11) &* P1
        ptr += 1
        len &-= 1
      end

      h ^= h >> 33
      h &*= P2
      h ^= h >> 29
      h &*= P3
      h ^ (h >> 32)
    end

    @[AlwaysInline]
    private def round(acc : UInt64, input : UInt64) : UInt64
      (acc &+ input &* P2).rotate_left(31) &* P1
    end

    @[AlwaysInline]
    private def merge(h : UInt64, v : UInt64) : UInt64
      (h ^ round(0_u64, v)) &* P1 &+ P4
    end

    @[AlwaysInline]
    private def le64(ptr : UInt8*) : UInt64
      value = uninitialized UInt64
      ptr.copy_to(pointerof(value).as(UInt8*), 8)
      value
    end
  end
end
