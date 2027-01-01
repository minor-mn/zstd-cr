module Zstd
  # Decompresses a Zstandard stream (RFC 8878), including concatenated and
  # skippable frames. Frames that need a dictionary are rejected.
  #
  # ```
  # Zstd::Reader.open(io, max_bytes: 10_i64 << 20) do |zstd|
  #   zstd.gets_to_end
  # end
  # ```
  #
  # A block is decoded as a whole, so a frame's content checksum is verified
  # before the last block of that frame is handed out.
  #
  # The reader buffers its input, so the underlying IO may end up positioned
  # past the end of the zstd stream.
  class Reader < IO
    property? sync_close : Bool = false
    getter? closed : Bool = false

    # Room behind the write position for copies that overrun.
    private SLACK  = 64
    private IN_CAP = BLOCK_MAX + 64
    # Largest window a frame read from an IO may ask for (the default limit
    # of the `zstd` tool).
    private MAX_WINDOW = 1_i64 << 27
    # Upper bound on the room kept beyond the window, which sets how often
    # the window is moved back to the front of the buffer.
    private EXTRA_MAX = 1 << 24

    # Layout of `@tables`, the current sequence tables, and of `DEFAULTS`.
    private LL_TABLE   =    0
    private OF_TABLE   =  512
    private ML_TABLE   =  768
    private TABLES     = 1280
    private LL_DEFAULT =    0
    private OF_DEFAULT =   64
    private ML_DEFAULT =   96

    # Sequence tables of the predefined distributions.
    private DEFAULTS = begin
      tables = Slice(UInt64).new(160)
      build_seq_table(LL_NORM.to_unsafe, 36, 6, tables.to_unsafe + LL_DEFAULT, LL_BASE.to_unsafe, LL_BITS.to_unsafe)
      build_seq_table(OF_NORM.to_unsafe, 29, 5, tables.to_unsafe + OF_DEFAULT, OF_BASE.to_unsafe, OF_BITS.to_unsafe)
      build_seq_table(ML_NORM.to_unsafe, 53, 6, tables.to_unsafe + ML_DEFAULT, ML_BASE.to_unsafe, ML_BITS.to_unsafe)
      tables
    end

    private LL_VALID = 1
    private OF_VALID = 2
    private ML_VALID = 4

    private enum State : UInt8
      Frame
      Block
      Done
      Failed
    end

    @io : IO = NullIO::INSTANCE
    # Current input: `@inbuf` when reading from an IO, or the caller's bytes.
    @input : Bytes = Bytes.empty
    @inbuf : Bytes = Bytes.empty
    @in_pos : Int32 = 0
    @in_end : Int32 = 0
    @from_io : Bool = false
    # Decoded data. Reading from an IO, the window followed by room for new
    # blocks; in `decompress_all`, the whole result.
    @out : Bytes = Bytes.empty
    @wpos : Int32 = 0
    @rpos : Int32 = 0
    @pending : Int32 = 0
    # Where the current frame's history starts in `@out`.
    @hist : Int32 = 0
    # How much history a slide keeps.
    @keep : Int32 = 0
    # Window size of the frame, the farthest a match may reach back.
    @window : UInt64 = 0_u64
    @direct : Bool = false
    @state : State = State::Frame
    @block_max : Int32 = 0
    @content_size : Int64 = -1_i64
    @frame_out : Int64 = 0_i64
    @checksum : Bool = false
    @xxh : XXH64 = XXH64.new
    @total : Int64 = 0_i64
    @limit : Int64
    @rep1 : UInt64 = 1_u64
    @rep2 : UInt64 = 4_u64
    @rep3 : UInt64 = 8_u64
    # Sequence decoding tables. Entry layout (64 bits):
    # - bits 32..63: baseline of the value
    # - bits 16..31: baseline of the next state
    # - bits  8..15: number of extra bits of the value
    # - bits  0..7 : number of bits of the next state
    @tables : Slice(UInt64)
    @ll_log : Int32 = 0
    @of_log : Int32 = 0
    @ml_log : Int32 = 0
    @fse_valid : Int32 = 0
    # Huffman decoding table: `bits << 8 | symbol`, indexed by `@huf_log` bits.
    @huf : Slice(UInt16)
    @huf_log : Int32 = 0
    # Literals of the current block, unless they are raw in the input.
    # Allocated when a block needs it.
    @lits : Bytes = Bytes.empty
    @lit_ptr : UInt8* = Pointer(UInt8).null
    @lit_size : Int32 = 0
    # End of the memory that may be read (not used) past the literals.
    @lit_safe : UInt8* = Pointer(UInt8).null
    # Results of `read_ncount`.
    @nc_log : Int32 = 0
    @nc_count : Int32 = 0

    # Reads a zstd stream from *io*. `max_bytes` caps the decompressed size
    # over all frames (0 means no cap); exceeding it raises `Zstd::LimitError`.
    def self.new(io : IO, sync_close : Bool = false, max_bytes : Int64 = 0_i64) : self
      reader = new(max_bytes)
      reader.attach(io.as(IO))
      reader.sync_close = sync_close
      reader
    end

    # Reads a zstd stream held in memory.
    def self.new(data : Bytes, max_bytes : Int64 = 0_i64) : self
      reader = new(max_bytes)
      reader.reset(data)
      reader
    end

    def self.open(io : IO, sync_close : Bool = false, max_bytes : Int64 = 0_i64, &)
      reader = new(io, sync_close, max_bytes)
      yield reader ensure reader.close
    end

    private def initialize(@limit : Int64)
      raise ArgumentError.new("max_bytes must not be negative") if @limit < 0
      @tables = Slice.new(GC.malloc_atomic(TABLES * 8).as(UInt64*), TABLES)
      @huf = Slice.new(GC.malloc_atomic(2048 * 2).as(UInt16*), 2048)
    end

    # Starts over on a new stream, reusing the buffers.
    def reset(io : IO) : Nil
      attach(io.as(IO))
    end

    protected def attach(io : IO) : Nil
      @io = io
      @from_io = true
      if @inbuf.empty?
        @inbuf = Slice.new(GC.malloc_atomic(IN_CAP + SLACK).as(UInt8*), IN_CAP + SLACK)
      end
      @input = @inbuf
      @in_pos = @in_end = 0
      start
    end

    # :ditto:
    def reset(data : Bytes) : Nil
      @io = NullIO::INSTANCE
      @from_io = false
      @input = data
      @in_pos = 0
      @in_end = data.size
      start
    end

    private def start : Nil
      @closed = false
      @direct = false
      @state = State::Frame
      @total = 0_i64
      @wpos = @rpos = @pending = @hist = 0
    end

    def read(slice : Bytes) : Int32
      raise IO::Error.new("Closed stream") if @closed
      return 0 if slice.empty?

      while @pending == 0
        case @state
        in .frame?
          return 0 unless start_frame
        in .block?
          read_block
        in .done?
          return 0
        in .failed?
          raise Zstd::Error.new("Corrupt zstd stream")
        end
      end

      count = Math.min(slice.size, @pending)
      (@out.to_unsafe + @rpos).copy_to(slice.to_unsafe, count)
      @rpos &+= count
      @pending &-= count
      count
    end

    def write(slice : Bytes) : Nil
      raise IO::Error.new("Can't write to Zstd::Reader")
    end

    def close : Nil
      return if @closed
      @closed = true
      @io.close if @sync_close
    end

    # :nodoc:
    #
    # Decodes everything that is left straight into one buffer, which is
    # sized from the frame header when that gives the content size.
    def decompress_all : Bytes
      @direct = true
      @out = Bytes.empty
      @wpos = @rpos = @pending = @hist = 0
      while true
        case @state
        in .frame?
          break unless start_frame
        in .block?
          read_block
        in .done?
          break
        in .failed?
          raise Zstd::Error.new("Corrupt zstd stream")
        end
      end
      result = @out[0, @wpos]
      @out = Bytes.empty
      @wpos = @pending = 0
      result
    end

    private def fail(message : String) : NoReturn
      @state = State::Failed
      @pending = 0
      raise Zstd::Error.new(message)
    end

    private def truncated : NoReturn
      fail("Unexpected end of zstd stream")
    end

    private def corrupt : NoReturn
      fail("Corrupt zstd block")
    end

    # --- input --------------------------------------------------------------

    # Makes *count* bytes available at `@in_pos`. False if the input ends
    # first.
    private def need(count : Int32) : Bool
      return true if @in_end &- @in_pos >= count
      return false unless @from_io
      base = @input.to_unsafe
      if @in_pos > 0
        rem = @in_end &- @in_pos
        (base + @in_pos).move_to(base, rem)
        @in_pos = 0
        @in_end = rem
      end
      while @in_end < count
        read = @io.read(@input[@in_end, IN_CAP &- @in_end])
        return false if read == 0
        @in_end &+= read
      end
      true
    end

    @[AlwaysInline]
    private def le16(ptr : UInt8*) : Int32
      ptr[0].to_i32! | (ptr[1].to_i32! << 8)
    end

    @[AlwaysInline]
    private def le24(ptr : UInt8*) : Int32
      ptr[0].to_i32! | (ptr[1].to_i32! << 8) | (ptr[2].to_i32! << 16)
    end

    @[AlwaysInline]
    private def le32(ptr : UInt8*) : UInt32
      value = uninitialized UInt32
      ptr.copy_to(pointerof(value).as(UInt8*), 4)
      value
    end

    @[AlwaysInline]
    private def le64(ptr : UInt8*) : UInt64
      value = uninitialized UInt64
      ptr.copy_to(pointerof(value).as(UInt8*), 8)
      value
    end

    @[AlwaysInline]
    private def highbit(value : Int32) : Int32
      31 &- value.leading_zeros_count
    end

    # --- frames -------------------------------------------------------------

    # Reads the next frame header, skipping skippable frames. False at the
    # end of the input.
    private def start_frame : Bool
      while true
        unless need(4)
          truncated unless @in_end == @in_pos
          @state = State::Done
          return false
        end
        magic = le32(@input.to_unsafe + @in_pos)
        break if magic == MAGIC
        fail("Invalid zstd magic number") unless magic & 0xFFFFFFF0_u32 == SKIPPABLE_MAGIC
        truncated unless need(8)
        left = le32(@input.to_unsafe + @in_pos + 4).to_i64
        @in_pos &+= 8
        while left > 0
          truncated unless need(1)
          take = Math.min(left, (@in_end &- @in_pos).to_i64).to_i32
          @in_pos &+= take
          left -= take
        end
      end

      truncated unless need(6)
      descriptor = @input.to_unsafe[@in_pos + 4].to_i32
      fail("Reserved bit set in zstd frame header") if descriptor & 0x08 != 0
      single = descriptor & 0x20 != 0
      dict_bytes = descriptor & 3
      dict_bytes = 4 if dict_bytes == 3
      size_flag = descriptor >> 6
      size_bytes = size_flag == 0 ? (single ? 1 : 0) : 1 << size_flag
      header = 5 + (single ? 0 : 1) + dict_bytes + size_bytes
      truncated unless need(header)
      ptr = @input.to_unsafe + @in_pos + 5

      window = 0_i64
      unless single
        base = 1_i64 << (10 + (ptr.value >> 3))
        window = base + (base >> 3) * (ptr.value & 7)
        ptr += 1
      end
      dictionary = 0_u32
      i = 0
      while i < dict_bytes
        dictionary |= ptr[i].to_u32! << (i << 3)
        i &+= 1
      end
      fail("zstd dictionaries are not supported") if dictionary != 0
      ptr += dict_bytes
      content_size = -1_i64
      case size_bytes
      when 1 then content_size = ptr.value.to_i64
      when 2 then content_size = le16(ptr).to_i64 + 256
      when 4 then content_size = le32(ptr).to_i64
      when 8
        value = le64(ptr)
        fail("zstd frame is too large") if value > Int64::MAX.to_u64
        content_size = value.to_i64
      end
      window = content_size if single
      @in_pos &+= header

      fail("zstd window is too large") if !@direct && window > MAX_WINDOW
      if @limit > 0 && content_size > @limit - @total
        @state = State::Failed
        raise Zstd::LimitError.new("Decompressed size exceeds #{@limit} bytes")
      end
      @content_size = content_size
      @frame_out = 0_i64
      @checksum = descriptor & 0x04 != 0
      @xxh.reset
      @block_max = Math.min(window, BLOCK_MAX.to_i64).to_i32
      @window = window.to_u64!
      @rep1 = 1_u64
      @rep2 = 4_u64
      @rep3 = 8_u64
      @huf_log = 0
      @fse_valid = 0

      if @direct
        @hist = @wpos
        if content_size > 0
          # Trusted only up to a multiple of the input size, so that a
          # forged header cannot ask for a huge buffer.
          trusted = Math.max(@input.size.to_i64 * 256, 1_i64 << 20)
          want = @wpos.to_i64 + Math.min(content_size, trusted) + SLACK
          grow(want) if want > @out.size && want <= Int32::MAX
        end
      else
        keep = window
        keep = Math.min(keep, @limit - @total) if @limit > 0
        cap = keep + Math.min(Math.max(keep, BLOCK_MAX.to_i64), EXTRA_MAX.to_i64) + SLACK
        cap = Math.min(cap, content_size + SLACK) if content_size >= 0
        grow(cap) if cap > @out.size
        @keep = keep.to_i32
        @wpos = @rpos = @hist = 0
      end
      @state = State::Block
      true
    end

    private def grow(capacity : Int64) : Nil
      fail("Output is too large") if capacity > Int32::MAX
      cap = capacity.to_i32
      ptr = if @out.empty? || !@direct
              GC.malloc_atomic(cap)
            else
              GC.realloc(@out.to_unsafe.as(Void*), LibC::SizeT.new(cap))
            end
      @out = Slice.new(ptr.as(UInt8*), cap)
    end

    # Makes room for *need* more bytes (plus `SLACK`) at `@wpos`.
    private def make_room(need : Int32) : Nil
      want = @wpos.to_i64 + need + SLACK
      return if want <= @out.size
      if @direct
        max = Int32::MAX.to_i64
        max = @limit + BLOCK_MAX + SLACK if @limit > 0 && @limit < (1_i64 << 30)
        cap = Math.max(want, @out.size.to_i64 * 2)
        cap = Math.max(cap, Math.min(@input.size.to_i64 * 3, 1_i64 << 26)) if @out.empty?
        grow(Math.max(want, Math.min(cap, max)))
      else
        # Nothing is pending here, so the window can move to the front.
        keep = Math.min(@wpos &- @hist, @keep)
        base = @out.to_unsafe
        (base + (@wpos &- keep)).move_to(base, keep)
        @wpos = @rpos = keep
        @hist = 0
      end
    end

    private def read_block : Nil
      truncated unless need(3)
      header = le24(@input.to_unsafe + @in_pos)
      @in_pos &+= 3
      last = header & 1 == 1
      type = (header >> 1) & 3
      size = header >> 3
      fail("zstd block is too large") if size > @block_max

      room = @block_max
      if @content_size >= 0
        room = Math.min(room.to_i64, @content_size - @frame_out).to_i32
      end
      count = 0
      case type
      when 0
        fail("zstd frame is larger than its content size") if size > room
        truncated unless need(size)
        make_room(size)
        (@input.to_unsafe + @in_pos).copy_to(@out.to_unsafe + @wpos, size)
        @in_pos &+= size
        count = size
      when 1
        fail("zstd frame is larger than its content size") if size > room
        truncated unless need(1)
        make_room(size)
        (@out.to_unsafe + @wpos).to_slice(size).fill(@input.to_unsafe[@in_pos])
        @in_pos &+= 1
        count = size
      when 2
        truncated unless need(size)
        make_room(room)
        count = decode_block(@input.to_unsafe + @in_pos, size, room)
        @in_pos &+= size
      else
        fail("Reserved zstd block type")
      end

      if count > 0
        @xxh.update(Slice.new(@out.to_unsafe + @wpos, count)) if @checksum
        @wpos &+= count
        @pending &+= count
        @frame_out += count
        @total += count
        if @limit > 0 && @total > @limit
          @pending = 0
          @state = State::Failed
          raise Zstd::LimitError.new("Decompressed size exceeds #{@limit} bytes")
        end
      end

      if last
        if @content_size >= 0 && @frame_out != @content_size
          fail("zstd frame is smaller than its content size")
        end
        if @checksum
          truncated unless need(4)
          expected = le32(@input.to_unsafe + @in_pos)
          @in_pos &+= 4
          fail("zstd content checksum mismatch") unless expected == @xxh.value.to_u32!
        end
        @state = State::Frame
      end
    end

    # --- FSE tables ---------------------------------------------------------

    # *count* (<= 16) bits at bit position *pos* of a forward bitstream. Bits
    # past the end read as zero.
    private def forward_bits(ptr : UInt8*, size : Int32, pos : Int32, count : Int32) : Int32
      index = pos >> 3
      value = 0_u32
      i = 0
      while i < 4
        value |= ptr[index &+ i].to_u32! << (i << 3) if index &+ i < size
        i &+= 1
      end
      ((value >> (pos & 7)) & ((1_u32 << count) &- 1)).to_i32!
    end

    # Reads a normalized distribution (RFC 8878, 4.1.1) into *norm*. Returns
    # the number of bytes used; the accuracy log and the number of symbols
    # are left in `@nc_log` and `@nc_count`.
    private def read_ncount(ptr : UInt8*, size : Int32, max_symbol : Int32, max_log : Int32, norm : Int16*) : Int32
      corrupt if size < 1
      log = forward_bits(ptr, size, 0, 4) &+ 5
      corrupt if log > max_log
      pos = 4
      remaining = 1 << log
      symbol = 0
      while remaining > 0
        corrupt if symbol > max_symbol
        bits = highbit(remaining &+ 1) &+ 1
        value = forward_bits(ptr, size, pos, bits)
        lower = (1 << (bits &- 1)) &- 1
        threshold = (1 << bits) &- 1 &- (remaining &+ 1)
        if (value & lower) < threshold
          pos &+= bits &- 1
          value &= lower
        else
          pos &+= bits
          value &-= threshold if value > lower
        end
        probability = value &- 1
        remaining &-= probability < 0 ? 1 : probability
        norm[symbol] = probability.to_i16!
        symbol &+= 1
        if probability == 0
          while true
            repeat = forward_bits(ptr, size, pos, 2)
            pos &+= 2
            corrupt if symbol &+ repeat > max_symbol &+ 1
            i = 0
            while i < repeat
              norm[symbol] = 0_i16
              symbol &+= 1
              i &+= 1
            end
            break unless repeat == 3
            corrupt if pos > size << 3
          end
        end
        corrupt if pos > size << 3
      end
      corrupt if remaining < 0
      @nc_log = log
      @nc_count = symbol
      (pos &+ 7) >> 3
    end

    # :nodoc:
    #
    # Builds the decoding table of a sequence code from its distribution.
    # False if the distribution does not fill the table.
    def self.build_seq_table(norm : Int16*, count : Int32, log : Int32, table : UInt64*, base : UInt32*, bits : UInt8*) : Bool
      symbols = uninitialized UInt8[512]
      nexts = uninitialized UInt16[64]
      size = 1 << log
      high = size &- 1
      s = 0
      while s < count
        if norm[s] < 0
          symbols.to_unsafe[high] = s.to_u8!
          high &-= 1
          nexts.to_unsafe[s] = 1_u16
        else
          nexts.to_unsafe[s] = norm[s].to_u16!
        end
        s &+= 1
      end
      step = (size >> 1) &+ (size >> 3) &+ 3
      mask = size &- 1
      pos = 0
      s = 0
      while s < count
        i = norm[s].to_i32
        while i > 0
          symbols.to_unsafe[pos] = s.to_u8!
          pos = (pos &+ step) & mask
          while pos > high
            pos = (pos &+ step) & mask
          end
          i &-= 1
        end
        s &+= 1
      end
      return false if pos != 0

      u = 0
      while u < size
        s = symbols.to_unsafe[u].to_i32
        x = nexts.to_unsafe[s].to_i32
        nexts.to_unsafe[s] = (x &+ 1).to_u16!
        nb = log &- (31 &- x.leading_zeros_count)
        state = (x << nb) &- size
        table[u] = nb.to_u64! | (bits[s].to_u64! << 8) | (state.to_u64! << 16) | (base[s].to_u64! << 32)
        u &+= 1
      end
      true
    end

    # Sets up one of the three sequence tables according to its compression
    # mode. Returns the number of bytes used.
    private def load_seq_table(mode : Int32, ptr : UInt8*, size : Int32, table : Int32, default : Int32, default_log : Int32, max_symbol : Int32, max_log : Int32, base : UInt32*, bits : UInt8*, valid : Int32) : Int32
      tables = @tables.to_unsafe
      log = default_log
      used = 0
      case mode
      when 0
        (DEFAULTS.to_unsafe + default).copy_to(tables + table, 1 << default_log)
      when 1
        corrupt if size < 1
        symbol = ptr.value.to_i32
        corrupt if symbol > max_symbol
        tables[table] = (bits[symbol].to_u64! << 8) | (base[symbol].to_u64! << 32)
        log = 0
        used = 1
      when 2
        norm = uninitialized Int16[64]
        used = read_ncount(ptr, size, max_symbol, max_log, norm.to_unsafe)
        log = @nc_log
        corrupt unless Reader.build_seq_table(norm.to_unsafe, @nc_count, log, tables + table, base, bits)
      else
        corrupt if @fse_valid & valid == 0
        return 0
      end
      @fse_valid |= valid
      case valid
      when LL_VALID then @ll_log = log
      when OF_VALID then @of_log = log
      else               @ml_log = log
      end
      used
    end

    # --- Huffman ------------------------------------------------------------

    # *count* bits at bit position *pos* of the *size* bytes at *ptr*; bits
    # outside of them read as zero.
    private def back_bits(ptr : UInt8*, size : Int32, pos : Int32, count : Int32) : Int32
      value = 0
      i = 0
      while i < count
        bit = pos &+ i
        if bit >= 0 && (bit >> 3) < size
          value |= ((ptr[bit >> 3] >> (bit & 7)) & 1).to_i32! << i
        end
        i &+= 1
      end
      value
    end

    # Decodes FSE-compressed Huffman weights (two interleaved states).
    # Returns how many there are.
    private def decode_weights(ptr : UInt8*, size : Int32, weights : UInt8*) : Int32
      norm = uninitialized Int16[16]
      used = read_ncount(ptr, size, 12, 6, norm.to_unsafe)
      log = @nc_log
      count = @nc_count

      symbols = uninitialized UInt8[64]
      nbits = uninitialized UInt8[64]
      bases = uninitialized UInt16[64]
      nexts = uninitialized UInt16[16]
      table_size = 1 << log
      high = table_size &- 1
      s = 0
      while s < count
        if norm.to_unsafe[s] < 0
          symbols.to_unsafe[high] = s.to_u8!
          high &-= 1
          nexts.to_unsafe[s] = 1_u16
        else
          nexts.to_unsafe[s] = norm.to_unsafe[s].to_u16!
        end
        s &+= 1
      end
      step = (table_size >> 1) &+ (table_size >> 3) &+ 3
      mask = table_size &- 1
      pos = 0
      s = 0
      while s < count
        i = norm.to_unsafe[s].to_i32
        while i > 0
          symbols.to_unsafe[pos] = s.to_u8!
          pos = (pos &+ step) & mask
          while pos > high
            pos = (pos &+ step) & mask
          end
          i &-= 1
        end
        s &+= 1
      end
      corrupt if pos != 0
      u = 0
      while u < table_size
        s = symbols.to_unsafe[u].to_i32
        x = nexts.to_unsafe[s].to_i32
        nexts.to_unsafe[s] = (x &+ 1).to_u16!
        nb = log &- highbit(x)
        nbits.to_unsafe[u] = nb.to_u8!
        bases.to_unsafe[u] = ((x << nb) &- table_size).to_u16!
        u &+= 1
      end

      stream = ptr + used
      len = size &- used
      corrupt if len < 1
      last = stream[len &- 1]
      corrupt if last == 0
      pos = (len << 3) &- last.leading_zeros_count.to_i32 &- 1
      pos &-= log
      s1 = back_bits(stream, len, pos, log)
      pos &-= log
      s2 = back_bits(stream, len, pos, log)
      corrupt if pos < 0

      n = 0
      while true
        corrupt if n >= 254
        weights[n] = symbols.to_unsafe[s1]
        n &+= 1
        nb = nbits.to_unsafe[s1].to_i32
        pos &-= nb
        s1 = bases.to_unsafe[s1].to_i32 &+ back_bits(stream, len, pos, nb)
        if pos < 0
          weights[n] = symbols.to_unsafe[s2]
          n &+= 1
          break
        end
        corrupt if n >= 254
        weights[n] = symbols.to_unsafe[s2]
        n &+= 1
        nb = nbits.to_unsafe[s2].to_i32
        pos &-= nb
        s2 = bases.to_unsafe[s2].to_i32 &+ back_bits(stream, len, pos, nb)
        if pos < 0
          weights[n] = symbols.to_unsafe[s1]
          n &+= 1
          break
        end
      end
      n
    end

    # Reads a Huffman tree description (RFC 8878, 4.2.1) and builds the
    # decoding table. Returns the number of bytes used.
    private def read_huffman(ptr : UInt8*, size : Int32) : Int32
      corrupt if size < 1
      weights = uninitialized UInt8[256]
      w = weights.to_unsafe
      header = ptr.value.to_i32
      if header >= 128
        count = header &- 127
        used = 1 &+ ((count &+ 1) >> 1)
        corrupt if used > size
        i = 0
        while i < count
          byte = ptr[1 &+ (i >> 1)]
          w[i] = i.even? ? byte >> 4 : byte & 15
          i &+= 1
        end
      else
        used = 1 &+ header
        corrupt if header == 0 || used > size
        count = decode_weights(ptr + 1, header, w)
      end

      ranks = uninitialized Int32[13]
      ranks.fill(0)
      sum = 0
      i = 0
      while i < count
        weight = w[i].to_i32
        corrupt if weight > 11
        ranks.to_unsafe[weight] &+= 1
        sum &+= (1 << weight) >> 1
        i &+= 1
      end
      corrupt if sum == 0
      log = highbit(sum) &+ 1
      corrupt if log > 11
      # The last weight is whatever completes the code.
      rest = (1 << log) &- sum
      corrupt if rest & (rest &- 1) != 0
      weight = highbit(rest) &+ 1
      w[count] = weight.to_u8!
      ranks.to_unsafe[weight] &+= 1
      count &+= 1

      # Codes go by ascending weight, then by symbol.
      starts = uninitialized Int32[13]
      pos = 0
      weight = 1
      while weight <= log
        starts.to_unsafe[weight] = pos
        pos &+= ranks.to_unsafe[weight] << (weight &- 1)
        weight &+= 1
      end
      table = @huf.to_unsafe
      i = 0
      while i < count
        weight = w[i].to_i32
        if weight != 0
          length = 1 << (weight &- 1)
          entry = (((log &+ 1 &- weight) << 8) | i).to_u16!
          start = starts.to_unsafe[weight]
          starts.to_unsafe[weight] = start &+ length
          k = 0
          while k < length
            table[start &+ k] = entry
            k &+= 1
          end
        end
        i &+= 1
      end
      @huf_log = log
      used
    end

    # Opens a backward bitstream of *size* (> 0) bytes: `bc` holds the eight
    # bytes at `bp`, of which the top `used` bits are consumed.
    private macro bit_open(bc, used, bp, src, size)
      %last = ({{src}})[{{size}} &- 1]
      corrupt if %last == 0
      if {{size}} >= 8
        {{bp}} = {{src}} + ({{size}} &- 8)
        {{bc}} = le64({{bp}})
        {{used}} = %last.leading_zeros_count.to_i32! &+ 1
      else
        {{bp}} = {{src}}
        {{bc}} = 0_u64
        %i = 0
        while %i < {{size}}
          {{bc}} |= ({{src}})[%i].to_u64!.unsafe_shl(%i << 3)
          %i &+= 1
        end
        {{used}} = ((8 &- {{size}}) << 3) &+ %last.leading_zeros_count.to_i32! &+ 1
      end
    end

    # Moves the container of a backward bitstream down to whole consumed
    # bytes, as far as the start `bs` allows. Reading past the start fails.
    #
    # As long as `bp >= bs + 8`, every reload leaves less than 8 bits consumed
    # and no more than 57 are taken before the next one, so that `used > 64`
    # only needs a look near the start.
    private macro bit_reload(bc, used, bp, bs)
      if {{bp}} >= {{bs}} + 8
        {{bp}} -= {{used}} >> 3
        {{used}} &= 7
        {{bc}} = le64({{bp}})
      elsif {{used}} > 64
        corrupt
      elsif {{bp}} > {{bs}}
        %n = Math.min(({{used}} >> 3).to_i64, {{bp}} - {{bs}}).to_i32!
        {{bp}} -= %n
        {{used}} &-= %n << 3
        {{bc}} = le64({{bp}})
      end
    end

    # The same where `bp >= bs + 8` is known.
    private macro bit_reload_fast(bc, used, bp)
      {{bp}} -= {{used}} >> 3
      {{used}} &= 7
      {{bc}} = le64({{bp}})
    end

    # Takes *count* (0..56) bits.
    private macro bit_take(bc, used, count)
      begin
        %value = {{bc}}.unsafe_shl({{used}} & 63).unsafe_shr(1).unsafe_shr(63 &- {{count}})
        {{used}} &+= {{count}}
        %value
      end
    end

    private macro huf_symbol(bc, used, op)
      %entry = table[{{bc}}.unsafe_shl({{used}} & 63).unsafe_shr(shift)]
      {{op}}.value = %entry.to_u8!
      {{op}} += 1
      {{used}} &+= (%entry >> 8).to_i32!
    end

    # Decodes the rest of a Huffman stream into `op...oend` and checks that
    # the stream ends there.
    private def huf_finish(bs : UInt8*, bc : UInt64, used : Int32, bp : UInt8*, op : UInt8*, oend : UInt8*) : Nil
      table = @huf.to_unsafe
      shift = 64 &- @huf_log
      while op + 5 <= oend && bp >= bs + 8
        bit_reload_fast(bc, used, bp)
        huf_symbol(bc, used, op)
        huf_symbol(bc, used, op)
        huf_symbol(bc, used, op)
        huf_symbol(bc, used, op)
        huf_symbol(bc, used, op)
      end
      while op < oend
        bit_reload(bc, used, bp, bs)
        huf_symbol(bc, used, op)
      end
      bit_reload(bc, used, bp, bs)
      corrupt unless bp == bs && used == 64
    end

    private def huf_decode1(src : UInt8*, size : Int32, dst : UInt8*, count : Int32) : Nil
      corrupt if size < 1
      bc = 0_u64
      used = 0
      bp = src
      bit_open(bc, used, bp, src, size)
      huf_finish(src, bc, used, bp, dst, dst + count)
    end

    private def huf_decode4(src : UInt8*, size : Int32, dst : UInt8*, count : Int32) : Nil
      corrupt if size < 10
      n1 = le16(src)
      n2 = le16(src + 2)
      n3 = le16(src + 4)
      n4 = size &- 6 &- n1 &- n2 &- n3
      corrupt if n1 == 0 || n2 == 0 || n3 == 0 || n4 < 1
      segment = (count &+ 3) >> 2
      corrupt if count < 6
      s1 = src + 6
      s2 = s1 + n1
      s3 = s2 + n2
      s4 = s3 + n3
      o1 = dst
      o2 = dst + segment
      o3 = o2 + segment
      o4 = o3 + segment
      e1 = o2
      e2 = o3
      e3 = o4
      oend = dst + count

      c1 = c2 = c3 = c4 = 0_u64
      u1 = u2 = u3 = u4 = 0
      p1 = p2 = p3 = p4 = src
      bit_open(c1, u1, p1, s1, n1)
      bit_open(c2, u2, p2, s2, n2)
      bit_open(c3, u3, p3, s3, n3)
      bit_open(c4, u4, p4, s4, n4)

      table = @huf.to_unsafe
      shift = 64 &- @huf_log
      # The last segment is the shortest one.
      while o4 + 5 <= oend && p1 >= s1 + 8 && p2 >= s2 + 8 && p3 >= s3 + 8 && p4 >= s4 + 8
        bit_reload_fast(c1, u1, p1)
        bit_reload_fast(c2, u2, p2)
        bit_reload_fast(c3, u3, p3)
        bit_reload_fast(c4, u4, p4)
        {% for _i in 0...5 %}
          huf_symbol(c1, u1, o1)
          huf_symbol(c2, u2, o2)
          huf_symbol(c3, u3, o3)
          huf_symbol(c4, u4, o4)
        {% end %}
      end
      huf_finish(s1, c1, u1, p1, o1, e1)
      huf_finish(s2, c2, u2, p2, o2, e2)
      huf_finish(s3, c3, u3, p3, o3, e3)
      huf_finish(s4, c4, u4, p4, o4, oend)
    end

    # --- blocks -------------------------------------------------------------

    # Makes `@lits` hold *count* literals: as many as a block of this frame
    # can have, if the frame header tells.
    private def reserve_literals(count : Int32) : Nil
      return if @lits.size >= count &+ SLACK
      size = BLOCK_MAX
      size = @content_size.to_i32 if @content_size >= 0 && @content_size < BLOCK_MAX
      size = Math.max(size, count) &+ SLACK
      @lits = Slice.new(GC.malloc_atomic(size).as(UInt8*), size)
    end

    # Decodes the literals section into `@lit_ptr` / `@lit_size`. Returns the
    # number of bytes used.
    private def decode_literals(ptr : UInt8*, size : Int32) : Int32
      corrupt if size < 1
      first = ptr.value.to_i32
      type = first & 3
      format = (first >> 2) & 3
      if type < 2
        case format
        when 1
          header = 2
          corrupt if size < 2
          count = le16(ptr) >> 4
        when 3
          header = 3
          corrupt if size < 3
          count = le24(ptr) >> 4
        else
          header = 1
          count = first >> 3
        end
        corrupt if count > BLOCK_MAX
        if type == 0
          corrupt if header &+ count > size
          @lit_ptr = ptr + header
          @lit_size = count
          @lit_safe = @input.to_unsafe + @in_end
          return header &+ count
        end
        corrupt if header &+ 1 > size
        reserve_literals(count)
        @lits.to_unsafe.to_slice(count).fill(ptr[header])
        @lit_ptr = @lits.to_unsafe
        @lit_size = count
        @lit_safe = @lits.to_unsafe + @lits.size
        return header &+ 1
      end

      corrupt if size < 3
      streams = format == 0 ? 1 : 4
      case format
      when 0, 1
        header = 3
        short = le24(ptr)
        count = (short >> 4) & 0x3ff
        packed = short >> 14
      when 2
        header = 4
        corrupt if size < 4
        long = le32(ptr)
        count = ((long >> 4) & 0x3fff).to_i32!
        packed = (long >> 18).to_i32!
      else
        header = 5
        corrupt if size < 5
        wide = le32(ptr).to_u64! | (ptr[4].to_u64! << 32)
        count = ((wide >> 4) & 0x3ffff).to_i32!
        packed = (wide >> 22).to_i32!
      end
      corrupt if count > BLOCK_MAX || count == 0 || header &+ packed > size
      reserve_literals(count)
      src = ptr + header
      left = packed
      if type == 2
        used = read_huffman(src, left)
        src += used
        left &-= used
      else
        corrupt if @huf_log == 0
      end
      if streams == 1
        huf_decode1(src, left, @lits.to_unsafe, count)
      else
        huf_decode4(src, left, @lits.to_unsafe, count)
      end
      @lit_ptr = @lits.to_unsafe
      @lit_size = count
      @lit_safe = @lits.to_unsafe + @lits.size
      header &+ packed
    end

    @[AlwaysInline]
    private def copy64(from : UInt8*, to : UInt8*) : Nil
      value = uninitialized UInt64
      from.copy_to(pointerof(value).as(UInt8*), 8)
      pointerof(value).as(UInt8*).copy_to(to, 8)
    end

    @[AlwaysInline]
    private def copy128(from : UInt8*, to : UInt8*) : Nil
      value = uninitialized UInt128
      from.copy_to(pointerof(value).as(UInt8*), 16)
      pointerof(value).as(UInt8*).copy_to(to, 16)
    end

    # Copies `length` bytes from `from` (`to - distance`) to `to`, using
    # wide unaligned loads/stores that may overrun by up to 15 bytes.
    @[AlwaysInline]
    private def copy_match(from : UInt8*, to : UInt8*, distance : Int32, length : Int32) : Nil
      if distance >= 16
        copy128(from, to)
        if length > 16
          rem = length &- 16
          f2 = from + 16
          t2 = to + 16
          while true
            copy128(f2, t2)
            rem &-= 16
            break if rem <= 0
            f2 += 16
            t2 += 16
          end
        end
      elsif distance >= 8
        copy64(from, to)
        if length > 8
          rem = length &- 8
          f2 = from + 8
          t2 = to + 8
          while true
            copy64(f2, t2)
            rem &-= 8
            break if rem <= 0
            f2 += 8
            t2 += 8
          end
        end
      elsif distance == 1
        word = from.value.to_u64! &* 0x0101010101010101_u64
        pointerof(word).as(UInt8*).copy_to(to, 8)
        if length > 8
          rem = length &- 8
          t2 = to + 8
          while true
            pointerof(word).as(UInt8*).copy_to(t2, 8)
            rem &-= 8
            break if rem <= 0
            t2 += 8
          end
        end
      else
        copy64(from, to)
        copy64(from, to + distance)
        copy64(to, to + (distance << 1)) if distance < 4
        if length > 8
          step = distance < 4 ? (distance << 2) : (distance << 1)
          rem = length &- step
          if rem > 0
            f2 = to
            t2 = to + step
            while true
              copy64(f2, t2)
              rem &-= 8
              break if rem <= 0
              f2 += 8
              t2 += 8
            end
          end
        end
      end
    end

    # Decodes a compressed block of *size* bytes at *ptr* to `@wpos`, where
    # at most *room* bytes may go. Returns how many bytes it produced.
    private def decode_block(ptr : UInt8*, size : Int32, room : Int32) : Int32
      used = decode_literals(ptr, size)
      ptr += used
      size &-= used

      out_start = @out.to_unsafe + @wpos
      op = out_start
      oend = out_start + room
      lp = @lit_ptr
      lend = lp + @lit_size

      corrupt if size < 1
      first = ptr.value.to_i32
      if first == 0
        corrupt if size != 1
        corrupt if @lit_size > room
        lp.copy_to(op, @lit_size)
        return @lit_size
      end
      if first < 128
        count = first
        used = 1
      elsif first < 255
        corrupt if size < 2
        count = ((first &- 128) << 8) &+ ptr[1]
        used = 2
      else
        corrupt if size < 3
        count = le16(ptr + 1) &+ 0x7f00
        used = 3
      end
      corrupt if size < used &+ 1
      modes = ptr[used].to_i32
      corrupt if modes & 3 != 0
      ptr += used &+ 1
      size &-= used &+ 1

      used = load_seq_table(modes >> 6, ptr, size, LL_TABLE, LL_DEFAULT, 6, 35, 9, LL_BASE.to_unsafe, LL_BITS.to_unsafe, LL_VALID)
      ptr += used
      size &-= used
      used = load_seq_table((modes >> 4) & 3, ptr, size, OF_TABLE, OF_DEFAULT, 5, 31, 8, OF_BASE.to_unsafe, OF_BITS.to_unsafe, OF_VALID)
      ptr += used
      size &-= used
      used = load_seq_table((modes >> 2) & 3, ptr, size, ML_TABLE, ML_DEFAULT, 6, 52, 9, ML_BASE.to_unsafe, ML_BITS.to_unsafe, ML_VALID)
      ptr += used
      size &-= used
      corrupt if size < 1

      tables = @tables.to_unsafe
      ll_table = tables + LL_TABLE
      of_table = tables + OF_TABLE
      ml_table = tables + ML_TABLE
      lsafe = @lit_safe
      hist = @out.to_unsafe + @hist
      window = @window
      r1 = @rep1
      r2 = @rep2
      r3 = @rep3

      bs = ptr
      bc = 0_u64
      bits = 0
      bp = ptr
      bit_open(bc, bits, bp, ptr, size)
      ll_log = @ll_log
      of_log = @of_log
      ml_log = @ml_log
      ll_state = bit_take(bc, bits, ll_log)
      of_state = bit_take(bc, bits, of_log)
      ml_state = bit_take(bc, bits, ml_log)

      while count > 0
        bit_reload(bc, bits, bp, bs)
        ll_entry = ll_table[ll_state]
        of_entry = of_table[of_state]
        ml_entry = ml_table[ml_state]
        of_bits = ((of_entry >> 8) & 0xff).to_i32!
        ml_bits = ((ml_entry >> 8) & 0xff).to_i32!
        ll_bits = ((ll_entry >> 8) & 0xff).to_i32!

        value = (of_entry >> 32) &+ bit_take(bc, bits, of_bits)
        if of_bits > 24
          bit_reload(bc, bits, bp, bs)
        end
        ml = ((ml_entry >> 32) &+ bit_take(bc, bits, ml_bits)).to_i32!
        ll = ((ll_entry >> 32) &+ bit_take(bc, bits, ll_bits)).to_i32!

        if value > 3
          offset = value &- 3
          r3 = r2
          r2 = r1
          r1 = offset
        else
          index = value &- 1
          index &+= 1 if ll == 0
          if index == 0
            offset = r1
          elsif index == 1
            offset = r2
            r2 = r1
            r1 = offset
          else
            offset = index == 2 ? r3 : r1 &- 1
            corrupt if offset == 0
            r3 = r2
            r2 = r1
            r1 = offset
          end
        end

        count &-= 1
        if count > 0
          if bits > 38
            bit_reload(bc, bits, bp, bs)
          end
          ll_state = ((ll_entry >> 16) & 0xffff) &+ bit_take(bc, bits, (ll_entry & 0xff).to_i32!)
          ml_state = ((ml_entry >> 16) & 0xffff) &+ bit_take(bc, bits, (ml_entry & 0xff).to_i32!)
          of_state = ((of_entry >> 16) & 0xffff) &+ bit_take(bc, bits, (of_entry & 0xff).to_i32!)
        end

        corrupt if ll.to_i64 > lend - lp || ll.to_i64 &+ ml > oend - op
        if lp + ll + 16 <= lsafe
          copy128(lp, op)
          if ll > 16
            from = lp + 16
            to = op + 16
            rem = ll &- 16
            while true
              copy128(from, to)
              rem &-= 16
              break if rem <= 0
              from += 16
              to += 16
            end
          end
        else
          lp.copy_to(op, ll)
        end
        lp += ll
        op += ll

        corrupt if offset > Math.min((op - hist).to_u64!, window)
        copy_match(op - offset, op, offset.to_i32!, ml)
        op += ml
      end

      bit_reload(bc, bits, bp, bs)
      corrupt unless bp == bs && bits == 64

      rest = lend - lp
      corrupt if rest > oend - op
      lp.copy_to(op, rest)
      op += rest
      @rep1 = r1
      @rep2 = r2
      @rep3 = r3
      (op - out_start).to_i32!
    end
  end
end
