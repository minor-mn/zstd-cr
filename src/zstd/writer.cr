module Zstd
  # Compresses into a Zstandard frame (RFC 8878).
  #
  # ```
  # Zstd::Writer.open(io, level: :fast) do |zstd|
  #   zstd << "data"
  # end
  # ```
  #
  # `#flush` ends the current block, so everything written so far can be
  # decoded. `#close` ends the frame; it has to be called.
  #
  # All buffers are allocated once in the constructor; `#reset` starts a new
  # frame with them.
  class Writer < IO
    property? sync_close : Bool = false
    getter? closed : Bool = false
    getter level : Level

    private SLACK = 64
    # Positions are moved back down when they get this far.
    private BIAS_MAX = 1 << 30

    # Layout of `@ct_state` (state tables) and `@ct_symbol` (two words per
    # symbol) of the FSE encoding tables.
    private LL_STATE  =    0
    private OF_STATE  =  512
    private ML_STATE  =  768
    private WT_STATE  = 1280
    private STATES    = 1344
    private LL_SYMBOL =    0
    private OF_SYMBOL =   72
    private ML_SYMBOL =  136
    private WT_SYMBOL =  242
    private SYMBOLS   =  268

    @io : IO
    @checksum : Bool
    @xxh : XXH64 = XXH64.new
    # Content size for the frame header, or -1 when it is not known.
    @pledged : Int64
    @header_written : Bool = false
    @first_block : Bool = true
    @wlog : Int32
    @wsize : Int32
    # What matches are searched in: the window buffer, or the caller's bytes
    # in `compress_all`.
    @source : Bytes = Bytes.empty
    @base : UInt8* = Pointer(UInt8).null
    @cap : Int32 = 0
    # End of the data in the window buffer, and of what has been compressed.
    @fill : Int32 = 0
    @done : Int32 = 0
    # Matches are searched by position: an index into the source plus
    # `@bias`, which grows instead of the hash tables being cleared or
    # adjusted. Positions before `@low` cannot be read.
    @bias : Int32 = 0
    @low : Int32 = 0
    # Positions by hash of the next bytes: five bytes, and eight bytes
    # (`Level::Default` only).
    @htab : Slice(UInt32) = Slice(UInt32).empty
    @ltab : Slice(UInt32) = Slice(UInt32).empty
    @hlog : Int32 = 0
    @llog : Int32 = 0
    @rep1 : Int32 = 1
    @rep2 : Int32 = 4
    @rep3 : Int32 = 8
    # Pending block: literals, and four words per sequence: the literal
    # length, the match length, the offset value (offset + 3, or a repeat
    # code) and room for their codes.
    @lits : Bytes = Bytes.empty
    @nlits : Int32 = 0
    @seqs : Slice(UInt32) = Slice(UInt32).empty
    @nseq : Int32 = 0
    @out : Bytes = Bytes.empty
    @counts : Slice(UInt32) = Slice(UInt32).empty
    @hbits : Bytes = Bytes.empty
    @hcode : Slice(UInt16) = Slice(UInt16).empty
    @ct_state : Slice(UInt16) = Slice(UInt16).empty
    @ct_symbol : Slice(Int32) = Slice(Int32).empty
    # Results of `plan_table`.
    @plan_mode : Int32 = 0
    @plan_log : Int32 = 0

    # With `checksum`, the frame ends with a checksum of its content, which
    # readers verify.
    def self.new(io : IO, level : Level = Level::Default, sync_close : Bool = false, checksum : Bool = true) : self
      writer = new(level, io.as(IO), checksum, -1_i64)
      writer.sync_close = sync_close
      writer
    end

    def self.open(io : IO, level : Level = Level::Default, sync_close : Bool = false, checksum : Bool = true, &)
      writer = new(io, level, sync_close, checksum)
      yield writer ensure writer.close
    end

    # :nodoc:
    #
    # Writes *data* to *io* as one frame that carries its content size,
    # searching for matches in *data* itself.
    def self.compress(io : IO, data : Bytes, level : Level, checksum : Bool) : Nil
      new(level, io.as(IO), checksum, data.size.to_i64).compress_all(data)
    end

    private def initialize(@level : Level, @io : IO, @checksum : Bool, @pledged : Int64)
      @wlog = @level.none? ? 17 : @level.fast? ? 19 : 21
      @wsize = 1 << @wlog
      if @pledged < 0
        @cap = @level.none? ? BLOCK_MAX * 2 : @wsize * 2
        @source = Slice.new(GC.malloc_atomic(@cap + SLACK).as(UInt8*), @cap + SLACK)
        @base = @source.to_unsafe
      end
      return if @level.none?

      # A table larger than the input is of no use.
      fit = @pledged < 0 ? 30 : Math.max(highbit(@pledged.to_i32 | 1) + 1, 8)
      @hlog = Math.min(@level.fast? ? 15 : 16, fit)
      @htab = Slice(UInt32).new(1 << @hlog)
      if @level.default?
        @llog = Math.min(17, fit)
        @ltab = Slice(UInt32).new(1 << @llog)
      end
      # No block is larger than the input.
      block = @pledged < 0 || @pledged > BLOCK_MAX ? BLOCK_MAX : Math.max(@pledged.to_i32, 64)
      # A match is at least four bytes long.
      sequences = block // 4 + 8
      # A sequence takes less than six bytes (26 bits of states and at most
      # 21 of offset for a match of four bytes; longer literals and matches
      # add fewer bits than they are bytes), so a block that comes out
      # larger than it went in still fits.
      room = block * 2 + 1024
      @lits = Slice.new(GC.malloc_atomic(block + SLACK).as(UInt8*), block + SLACK)
      @seqs = Slice.new(GC.malloc_atomic(sequences * 16).as(UInt32*), sequences * 4)
      @out = Slice.new(GC.malloc_atomic(room).as(UInt8*), room)
      @counts = Slice.new(GC.malloc_atomic(256 * 4).as(UInt32*), 256)
      @hbits = Slice.new(GC.malloc_atomic(256).as(UInt8*), 256)
      @hcode = Slice.new(GC.malloc_atomic(256 * 2).as(UInt16*), 256)
      @ct_state = Slice.new(GC.malloc_atomic(STATES * 2).as(UInt16*), STATES)
      @ct_symbol = Slice.new(GC.malloc_atomic(SYMBOLS * 4).as(Int32*), SYMBOLS)
    end

    # Starts a new frame on *io*, reusing the buffers. What was written to
    # a frame that has not been closed is dropped.
    def reset(io : IO) : Nil
      @io = io.as(IO)
      @closed = false
      @header_written = false
      @first_block = true
      @xxh.reset
      @rep1 = 1
      @rep2 = 4
      @rep3 = 8
      # Leaves the positions of the last frame further back than a window.
      @bias += @fill + @wsize + 1
      @fill = @done = 0
      if @bias > BIAS_MAX
        @htab.fill(0_u32)
        @ltab.fill(0_u32)
        @bias = 0
      end
      @low = @bias
    end

    def read(slice : Bytes) : Int32
      raise IO::Error.new("Can't read from Zstd::Writer")
    end

    def write(slice : Bytes) : Nil
      raise IO::Error.new("Closed stream") if @closed
      return if slice.empty?
      @xxh.update(slice) if @checksum
      ptr = slice.to_unsafe
      left = slice.size
      while left > 0
        slide if @fill == @cap
        count = Math.min(@cap - @fill, left)
        ptr.copy_to(@base + @fill, count)
        @fill += count
        ptr += count
        left -= count
        # A full block waits until more data follows it, so that `close`
        # can mark it as the last one.
        while @fill - @done > BLOCK_MAX
          compress_block(@done, BLOCK_MAX, false)
          @done += BLOCK_MAX
        end
      end
    end

    # Ends the current block and flushes the underlying IO.
    def flush : Nil
      return if @closed
      if @fill > @done
        compress_block(@done, @fill - @done, false)
        @done = @fill
      elsif !@header_written
        write_header
      end
      @io.flush
    end

    # Ends the frame. Closes the underlying IO if `sync_close?`.
    def close : Nil
      return if @closed
      compress_block(@done, @fill - @done, true)
      @done = @fill
      write_checksum
      @closed = true
      @io.close if @sync_close
    end

    # :nodoc:
    def compress_all(data : Bytes) : Nil
      @source = data
      @base = data.to_unsafe
      @xxh.update(data) if @checksum
      pos = 0
      while true
        count = Math.min(BLOCK_MAX, data.size - pos)
        last = pos + count == data.size
        compress_block(pos, count, last)
        pos += count
        break if last
      end
      write_checksum
      @closed = true
    end

    # --- frame --------------------------------------------------------------

    private def put32(ptr : UInt8*, value : UInt32) : Nil
      ptr[0] = value.to_u8!
      ptr[1] = (value >> 8).to_u8!
      ptr[2] = (value >> 16).to_u8!
      ptr[3] = (value >> 24).to_u8!
    end

    private def write_header : Nil
      header = uninitialized UInt8[16]
      ptr = header.to_unsafe
      put32(ptr, MAGIC)
      flags = @checksum ? 0x04 : 0x00
      size = 6
      if @pledged < 0
        ptr[4] = flags.to_u8
        ptr[5] = ((@wlog - 10) << 3).to_u8
      elsif @pledged > @wsize
        ptr[4] = (flags | 0x80).to_u8
        ptr[5] = ((@wlog - 10) << 3).to_u8
        put32(ptr + 6, @pledged.to_u32)
        size = 10
      elsif @pledged < 256
        # Single segment: the window is the content.
        ptr[4] = (flags | 0x20).to_u8
        ptr[5] = @pledged.to_u8
      elsif @pledged < 65536 + 256
        ptr[4] = (flags | 0x60).to_u8
        value = (@pledged - 256).to_u32
        ptr[5] = value.to_u8!
        ptr[6] = (value >> 8).to_u8!
        size = 7
      else
        ptr[4] = (flags | 0xa0).to_u8
        put32(ptr + 5, @pledged.to_u32)
        size = 9
      end
      @io.write(Slice.new(ptr, size))
      @header_written = true
    end

    private def write_checksum : Nil
      return unless @checksum
      trailer = uninitialized UInt8[4]
      put32(trailer.to_unsafe, @xxh.value.to_u32!)
      @io.write(trailer.to_slice)
    end

    private def put_block_header(ptr : UInt8*, type : Int32, size : Int32, last : Bool) : Nil
      value = (last ? 1 : 0) | (type << 1) | (size << 3)
      ptr[0] = value.to_u8!
      ptr[1] = (value >> 8).to_u8!
      ptr[2] = (value >> 16).to_u8!
    end

    # Moves the window to the front of the buffer. Called when the buffer is
    # full, with less than a block not yet compressed.
    private def slide : Nil
      shift = @done - (@level.none? ? 0 : @wsize)
      (@base + shift).move_to(@base, @fill - shift)
      @fill -= shift
      @done -= shift
      return if @level.none?
      # What is gone is further back than a window, so the tables can stay
      # as they are.
      @bias += shift
      @low = @bias if @low < @bias
      if @bias > BIAS_MAX
        rebase(@htab, @bias.to_u32)
        rebase(@ltab, @bias.to_u32)
        @low -= @bias
        @bias = 0
      end
    end

    private def rebase(table : Slice(UInt32), shift : UInt32) : Nil
      ptr = table.to_unsafe
      i = 0
      while i < table.size
        value = ptr[i]
        ptr[i] = value > shift ? value &- shift : 0_u32
        i &+= 1
      end
    end

    # Writes the *size* bytes at *start* of the source as one block.
    private def compress_block(start : Int32, size : Int32, last : Bool) : Nil
      write_header unless @header_written
      src = @base + start
      header = uninitialized UInt8[4]

      if !@level.none? && size > 0
        if size >= 4 && !@first_block && match_len(src + 1, src, src + size) == size - 1
          put_block_header(header.to_unsafe, 1, size, last)
          header[3] = src.value
          @io.write(header.to_slice)
          return
        end

        rep1 = @rep1
        rep2 = @rep2
        rep3 = @rep3
        @nseq = 0
        @nlits = 0
        if @level.fast?
          find_fast(start + @bias, start + size + @bias)
        else
          find_default(start + @bias, start + size + @bias)
        end
        packed = encode_block(size)
        @first_block = false
        if packed > 0
          put_block_header(@out.to_unsafe, 2, packed, last)
          @io.write(@out[0, packed + 3])
          return
        end
        # A raw block leaves the decoder's repeat offsets alone.
        @rep1 = rep1
        @rep2 = rep2
        @rep3 = rep3
      end

      @first_block = false
      put_block_header(header.to_unsafe, 0, size, last)
      @io.write(header.to_slice[0, 3])
      @io.write(Slice.new(src, size)) if size > 0
    end

    # --- matching -----------------------------------------------------------

    @[AlwaysInline]
    private def highbit(value : Int32) : Int32
      31 &- value.leading_zeros_count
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
    private def copy128(from : UInt8*, to : UInt8*) : Nil
      value = uninitialized UInt128
      from.copy_to(pointerof(value).as(UInt8*), 16)
      pointerof(value).as(UInt8*).copy_to(to, 16)
    end

    @[AlwaysInline]
    private def hash5(value : UInt64, log : Int32) : Int32
      ((value << 24) &* 889523592379_u64).unsafe_shr(64 &- log).to_i32!
    end

    @[AlwaysInline]
    private def hash8(value : UInt64, log : Int32) : Int32
      (value &* 0xCF1BBCDCB7A56463_u64).unsafe_shr(64 &- log).to_i32!
    end

    # How many bytes at *a* equal those at *b* (which is before *a*), not
    # reading *a* beyond *stop*.
    @[AlwaysInline]
    private def match_len(a : UInt8*, b : UInt8*, stop : UInt8*) : Int32
      start = a
      while a + 8 <= stop
        diff = le64(a) ^ le64(b)
        return (a - start).to_i32! &+ (diff.trailing_zeros_count >> 3) if diff != 0
        a += 8
        b += 8
      end
      while a < stop && a.value == b.value
        a += 1
        b += 1
      end
      (a - start).to_i32!
    end

    # Adds a sequence of *ll* literals at *lits* and a match, tracking the
    # repeat offsets the way a decoder does. Up to *safe* the source may be
    # read beyond the literals.
    @[AlwaysInline]
    private def store(lits : UInt8*, ll : Int32, offset : Int32, ml : Int32, safe : UInt8*) : Nil
      to = @lits.to_unsafe + @nlits
      if lits + ll + 16 <= safe
        copy128(lits, to)
        if ll > 16
          from = lits + 16
          to += 16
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
        lits.copy_to(to, ll)
      end
      @nlits &+= ll

      rep1 = @rep1
      rep2 = @rep2
      rep3 = @rep3
      if ll > 0 && offset == rep1
        value = 1
      elsif offset == rep2
        value = ll > 0 ? 2 : 1
        @rep2 = rep1
        @rep1 = offset
      else
        if offset == rep3
          value = ll > 0 ? 3 : 2
        elsif ll == 0 && offset == rep1 &- 1
          value = 3
        else
          value = offset &+ 3
        end
        @rep3 = rep2
        @rep2 = rep1
        @rep1 = offset
      end

      index = @nseq
      seq = @seqs.to_unsafe + (index << 2)
      seq[0] = ll.to_u32!
      seq[1] = ml.to_u32!
      seq[2] = value.to_u32!
      @nseq = index &+ 1
    end

    private def store_tail(lits : UInt8*, count : Int32) : Nil
      lits.copy_to(@lits.to_unsafe + @nlits, count)
      @nlits &+= count
    end

    # Greedy matching over the positions `start...stop` with one hash table.
    private def find_fast(start : Int32, stop : Int32) : Nil
      base = @base - @bias
      low = @low
      table = @htab.to_unsafe
      log = @hlog
      window = @wsize
      iend = base + stop
      ip = start
      anchor = start
      limit = stop &- 9
      while ip < limit
        cur = base + ip
        v = le64(cur)
        h = hash5(v, log)
        cand = table[h].to_i32!
        table[h] = ip.to_u32!
        rep = @rep1
        if ip &+ 1 &- low >= rep && le32(cur + 1) == le32(cur + 1 - rep)
          ip &+= 1
          ml = 4 &+ match_len(cur + 5, cur + 5 - rep, iend)
          offset = rep
        elsif cand < ip && ip &- cand <= window && le32(base + cand) == v.to_u32!
          ml = 4 &+ match_len(cur + 4, base + cand + 4, iend)
          offset = ip &- cand
          while ip > anchor && cand > low && base[ip &- 1] == base[cand &- 1]
            ip &-= 1
            cand &-= 1
            ml &+= 1
          end
        else
          ip &+= 1 &+ ((ip &- anchor) >> 6)
          next
        end
        store(base + anchor, ip &- anchor, offset, ml, iend)
        ip &+= ml
        anchor = ip

        if ip < limit
          table[hash5(le64(base + ip - 2), log)] = (ip &- 2).to_u32!
          # The second repeat offset often matches right after a match.
          while ip < limit
            rep = @rep2
            break unless ip &- low >= rep && le32(base + ip) == le32(base + ip - rep)
            ml = 4 &+ match_len(base + ip + 4, base + ip + 4 - rep, iend)
            table[hash5(le64(base + ip), log)] = ip.to_u32!
            store(base + ip, 0, rep, ml, iend)
            ip &+= ml
            anchor = ip
          end
        end
      end
      store_tail(base + anchor, stop &- anchor)
    end

    # Greedy matching over the positions `start...stop` with a table of eight-byte hashes
    # for long matches and one of five-byte hashes for short ones.
    private def find_default(start : Int32, stop : Int32) : Nil
      base = @base - @bias
      low = @low
      short = @htab.to_unsafe
      long = @ltab.to_unsafe
      short_log = @hlog
      long_log = @llog
      window = @wsize
      iend = base + stop
      ip = start
      anchor = start
      limit = stop &- 9
      while ip < limit
        cur = base + ip
        v = le64(cur)
        hl = hash8(v, long_log)
        hs = hash5(v, short_log)
        cl = long[hl].to_i32!
        cs = short[hs].to_i32!
        long[hl] = ip.to_u32!
        short[hs] = ip.to_u32!
        rep = @rep1
        if ip &+ 1 &- low >= rep && le32(cur + 1) == le32(cur + 1 - rep)
          ip &+= 1
          ml = 4 &+ match_len(cur + 5, cur + 5 - rep, iend)
          offset = rep
        else
          if cl < ip && ip &- cl <= window && le64(base + cl) == v
            cand = cl
            ml = 8 &+ match_len(cur + 8, base + cl + 8, iend)
          elsif cs < ip && ip &- cs <= window && le32(base + cs) == v.to_u32!
            # A long match one byte on is worth more than this short one.
            v1 = le64(cur + 1)
            hl1 = hash8(v1, long_log)
            cl1 = long[hl1].to_i32!
            long[hl1] = (ip &+ 1).to_u32!
            if cl1 <= ip && ip &+ 1 &- cl1 <= window && le64(base + cl1) == v1
              ip &+= 1
              cand = cl1
              ml = 8 &+ match_len(cur + 9, base + cl1 + 8, iend)
            else
              cand = cs
              ml = 4 &+ match_len(cur + 4, base + cs + 4, iend)
            end
          else
            ip &+= 1 &+ ((ip &- anchor) >> 8)
            next
          end
          offset = ip &- cand
          while ip > anchor && cand > low && base[ip &- 1] == base[cand &- 1]
            ip &-= 1
            cand &-= 1
            ml &+= 1
          end
        end
        match = ip
        store(base + anchor, ip &- anchor, offset, ml, iend)
        ip &+= ml
        anchor = ip

        if ip < limit
          v = le64(base + match + 2)
          long[hash8(v, long_log)] = (match &+ 2).to_u32!
          short[hash5(v, short_log)] = (match &+ 2).to_u32!
          long[hash8(le64(base + ip - 2), long_log)] = (ip &- 2).to_u32!
          short[hash5(le64(base + ip - 1), short_log)] = (ip &- 1).to_u32!
          while ip < limit
            rep = @rep2
            break unless ip &- low >= rep && le32(base + ip) == le32(base + ip - rep)
            ml = 4 &+ match_len(base + ip + 4, base + ip + 4 - rep, iend)
            v = le64(base + ip)
            long[hash8(v, long_log)] = ip.to_u32!
            short[hash5(v, short_log)] = ip.to_u32!
            store(base + ip, 0, rep, ml, iend)
            ip &+= ml
            anchor = ip
          end
        end
      end
      store_tail(base + anchor, stop &- anchor)
    end

    # --- bit output ---------------------------------------------------------

    # Moves the whole bytes of the bit buffer `bb` (`bn` <= 63 bits) to `p`.
    # Eight bytes are written whatever `bn` is.
    private macro flush_bits(bb, bn, p)
      %word = {{bb}}
      pointerof(%word).as(UInt8*).copy_to({{p}}, 8)
      {{p}} += {{bn}} >> 3
      {{bb}} = {{bb}}.unsafe_shr({{bn}} & ~7)
      {{bn}} &= 7
    end

    private macro put_bits(bb, bn, value, count)
      {{bb}} |= ({{value}}).to_u64!.unsafe_shl({{bn}})
      {{bn}} &+= {{count}}
    end

    # Ends a backward bitstream with its marker bit.
    private macro close_bits(bb, bn, p)
      put_bits({{bb}}, {{bn}}, 1, 1)
      flush_bits({{bb}}, {{bn}}, {{p}})
      {{p}} += 1 if {{bn}} > 0
    end

    # --- FSE ----------------------------------------------------------------

    # Scales *counts* (which add up to *total*) to a distribution that adds
    # up to `1 << log`, with at least 1 for every symbol that occurs.
    private def normalize(counts : UInt32*, count : Int32, total : Int32, log : Int32, norm : Int16*) : Nil
      size = 1 << log
      sum = 0
      largest = 0
      s = 0
      while s < count
        c = counts[s]
        if c == 0
          norm[s] = 0_i16
        else
          n = ((c.to_u64! &* size &+ (total >> 1)) // total).to_i32!
          n = 1 if n == 0
          norm[s] = n.to_i16!
          sum &+= n
          largest = s if c > counts[largest]
        end
        s &+= 1
      end
      diff = size &- sum
      adjusted = norm[largest].to_i32 &+ diff
      if adjusted > 0
        norm[largest] = adjusted.to_i16!
        return
      end
      # Rounding up took more than the largest symbol can give back.
      while diff < 0
        best = 0
        s = 0
        while s < count
          best = s if norm[s] > norm[best]
          s &+= 1
        end
        norm[best] &-= 1
        diff &+= 1
      end
    end

    # Writes a distribution (RFC 8878, 4.1.1). Returns its size in bytes.
    private def write_ncount(dst : UInt8*, norm : Int16*, count : Int32, log : Int32) : Int32
      bb = 0_u64
      bn = 0
      p = dst
      put_bits(bb, bn, log &- 5, 4)
      remaining = 1 << log
      s = 0
      while remaining > 0
        n = norm[s].to_i32
        s &+= 1
        value = n &+ 1
        bits = highbit(remaining &+ 1) &+ 1
        lower = (1 << (bits &- 1)) &- 1
        threshold = (1 << bits) &- 1 &- (remaining &+ 1)
        if value < threshold
          put_bits(bb, bn, value, bits &- 1)
        elsif value <= lower
          put_bits(bb, bn, value, bits)
        else
          put_bits(bb, bn, value &+ threshold, bits)
        end
        remaining &-= n < 0 ? 1 : n
        flush_bits(bb, bn, p)
        if n == 0
          zeros = 0
          while s < count && norm[s] == 0
            zeros &+= 1
            s &+= 1
          end
          while zeros >= 3
            put_bits(bb, bn, 3, 2)
            zeros &-= 3
            flush_bits(bb, bn, p)
          end
          put_bits(bb, bn, zeros, 2)
        end
      end
      flush_bits(bb, bn, p)
      p += 1 if bn > 0
      (p - dst).to_i32!
    end

    # Builds the encoding table of a distribution: the next states by symbol
    # in *states*, and per symbol two words in *symbols* that give the number
    # of bits to write and where its states are.
    private def build_ctable(norm : Int16*, count : Int32, log : Int32, states : UInt16*, symbols : Int32*) : Nil
      spread = uninitialized UInt8[512]
      cumul = uninitialized Int32[64]
      size = 1 << log
      high = size &- 1
      total = 0
      s = 0
      while s < count
        cumul.to_unsafe[s] = total
        if norm[s] < 0
          spread.to_unsafe[high] = s.to_u8!
          high &-= 1
          total &+= 1
        else
          total &+= norm[s]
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
          spread.to_unsafe[pos] = s.to_u8!
          pos = (pos &+ step) & mask
          while pos > high
            pos = (pos &+ step) & mask
          end
          i &-= 1
        end
        s &+= 1
      end
      u = 0
      while u < size
        s = spread.to_unsafe[u].to_i32
        states[cumul.to_unsafe[s]] = (size &+ u).to_u16!
        cumul.to_unsafe[s] &+= 1
        u &+= 1
      end

      total = 0
      s = 0
      while s < count
        n = norm[s].to_i32
        if n == 0
          symbols[s << 1] = ((log &+ 1) << 16) &- size
          symbols[(s << 1) &+ 1] = 0
        elsif n == 1 || n < 0
          symbols[s << 1] = (log << 16) &- size
          symbols[(s << 1) &+ 1] = total &- 1
          total &+= 1
        else
          max_bits = log &- highbit(n &- 1)
          symbols[s << 1] = (max_bits << 16) &- (n << max_bits)
          symbols[(s << 1) &+ 1] = total &- n
          total &+= n
        end
        s &+= 1
      end
    end

    # The state that encodes *symbol* first (and is read last), costing no
    # bits.
    private macro fse_first(state, states, symbols, symbol)
      %delta = {{symbols}}[{{symbol}} << 1]
      %bits = (%delta &+ 0x8000) >> 16
      {{state}} = {{states}}[(((%bits << 16) &- %delta) >> %bits) &+ {{symbols}}[({{symbol}} << 1) &+ 1]].to_i32!
    end

    private macro fse_put(bb, bn, state, states, symbols, symbol)
      %bits = ({{state}} &+ {{symbols}}[{{symbol}} << 1]) >> 16
      put_bits({{bb}}, {{bn}}, {{state}} & ((1 << %bits) &- 1), %bits)
      {{state}} = {{states}}[({{state}} >> %bits) &+ {{symbols}}[({{symbol}} << 1) &+ 1]].to_i32!
    end

    # Cost of a symbol of probability `norm / (1 << log)` in 1/256 bits.
    @[AlwaysInline]
    private def bit_cost(norm : Int32, log : Int32) : Int32
      n = norm < 0 ? 1 : norm
      high = highbit(n)
      (log << 8) &- (high << 8) &- (((n << 8) >> high) &- 256)
    end

    # --- Huffman ------------------------------------------------------------

    # Code lengths of at most *limit* bits into `@hbits` for the symbols
    # with a non-zero frequency (at least two): minimum-redundancy lengths
    # (Moffat & Katajainen, in place), then the Kraft sum is repaired if the
    # limit cut anything. Returns the longest length.
    private def build_lengths(freq : UInt32*, count : Int32, limit : Int32) : Int32
      keys = uninitialized UInt64[256]
      depths = uninitialized Int32[256]
      key = keys.to_unsafe
      a = depths.to_unsafe
      lens = @hbits.to_unsafe
      lens.clear(256)
      n = 0
      i = 0
      while i < count
        if freq[i] != 0
          key[n] = (freq[i].to_u64! << 8) | i.to_u64!
          n += 1
        end
        i += 1
      end

      # Shell sort by ascending frequency (ties by symbol, so deterministic).
      gap = n >> 1
      while gap > 0
        i = gap
        while i < n
          value = key[i]
          j = i
          while j >= gap && key[j - gap] > value
            key[j] = key[j - gap]
            j -= gap
          end
          key[j] = value
          i += 1
        end
        gap = gap == 2 ? 1 : gap * 5 // 11
      end

      i = 0
      while i < n
        a[i] = (key[i] >> 8).to_i32!
        i += 1
      end

      a[0] += a[1]
      root = 0
      leaf = 2
      nxt = 1
      while nxt < n - 1
        if leaf >= n || a[root] < a[leaf]
          a[nxt] = a[root]
          a[root] = nxt
          root += 1
        else
          a[nxt] = a[leaf]
          leaf += 1
        end
        if leaf >= n || (root < nxt && a[root] < a[leaf])
          a[nxt] += a[root]
          a[root] = nxt
          root += 1
        else
          a[nxt] += a[leaf]
          leaf += 1
        end
        nxt += 1
      end
      a[n - 2] = 0
      nxt = n - 3
      while nxt >= 0
        a[nxt] = a[a[nxt]] + 1
        nxt -= 1
      end
      available = 1
      used = 0
      depth = 0
      root = n - 2
      nxt = n - 1
      while available > 0
        while root >= 0 && a[root] == depth
          used += 1
          root -= 1
        end
        while available > used
          a[nxt] = depth
          nxt -= 1
          available -= 1
        end
        available = used << 1
        depth += 1
        used = 0
      end

      per_length = uninitialized Int32[16]
      per_length.fill(0)
      num = per_length.to_unsafe
      i = 0
      while i < n
        num[Math.min(a[i], limit)] += 1
        i += 1
      end
      total = 0
      i = 1
      while i <= limit
        total += num[i] << (limit - i)
        i += 1
      end
      while total > (1 << limit)
        num[limit] -= 1
        i = limit - 1
        while i > 0
          if num[i] > 0
            num[i] -= 1
            num[i + 1] += 2
            break
          end
          i -= 1
        end
        total -= 1
      end

      # Ascending frequency gets the longest codes first.
      longest = 0
      index = 0
      length = limit
      while length > 0
        longest = length if longest == 0 && num[length] > 0
        i = num[length]
        while i > 0
          lens[key[index] & 0xff] = length.to_u8!
          index += 1
          i -= 1
        end
        length -= 1
      end
      longest
    end

    # FSE-compresses *count* Huffman weights to *dst*. Returns the size, or
    # 0 if that does not work out.
    private def compress_weights(weights : UInt8*, count : Int32, dst : UInt8*) : Int32
      return 0 if count < 3
      hist = uninitialized UInt32[16]
      hist.fill(0_u32)
      i = 0
      while i < count
        hist.to_unsafe[weights[i]] &+= 1
        i &+= 1
      end
      max = 0_u32
      top = 0
      i = 0
      while i < 13
        c = hist.to_unsafe[i]
        if c > 0
          top = i
          max = c if c > max
        end
        i &+= 1
      end
      return 0 if max == count || max == 1 || top == 0

      log = Math.min(6, highbit(count &- 1) &- 2)
      log = Math.max(log, Math.min(highbit(count) &+ 1, highbit(top) &+ 2))
      log = log.clamp(5, 6)
      norm = uninitialized Int16[16]
      normalize(hist.to_unsafe, top &+ 1, count, log, norm.to_unsafe)
      p = dst + write_ncount(dst, norm.to_unsafe, top &+ 1, log)
      states = @ct_state.to_unsafe + WT_STATE
      symbols = @ct_symbol.to_unsafe + WT_SYMBOL
      build_ctable(norm.to_unsafe, top &+ 1, log, states, symbols)

      # Two interleaved states, from the last weight to the first.
      bb = 0_u64
      bn = 0
      s1 = 0
      s2 = 0
      i = count
      if count.odd?
        fse_first(s1, states, symbols, weights[i &- 1].to_i32)
        fse_first(s2, states, symbols, weights[i &- 2].to_i32)
        fse_put(bb, bn, s1, states, symbols, weights[i &- 3].to_i32)
        i &-= 3
      else
        fse_first(s2, states, symbols, weights[i &- 1].to_i32)
        fse_first(s1, states, symbols, weights[i &- 2].to_i32)
        i &-= 2
      end
      while i > 0
        fse_put(bb, bn, s2, states, symbols, weights[i &- 1].to_i32)
        fse_put(bb, bn, s1, states, symbols, weights[i &- 2].to_i32)
        flush_bits(bb, bn, p)
        i &-= 2
      end
      mask = (1 << log) &- 1
      put_bits(bb, bn, s2 & mask, log)
      put_bits(bb, bn, s1 & mask, log)
      close_bits(bb, bn, p)
      (p - dst).to_i32!
    end

    # Writes the Huffman tree description for the lengths in `@hbits`, whose
    # highest symbol is *last*. Returns its size, or 0 if the tree cannot be
    # described.
    private def write_tree(dst : UInt8*, last : Int32, longest : Int32) : Int32
      weights = uninitialized UInt8[256]
      w = weights.to_unsafe
      lens = @hbits.to_unsafe
      i = 0
      while i < last
        w[i] = lens[i] == 0 ? 0_u8 : (longest &+ 1 &- lens[i]).to_u8!
        i &+= 1
      end
      # The weight of the last symbol is implied.
      direct = (last &+ 1) >> 1
      size = compress_weights(w, last, dst + 1)
      if size > 1 && (last > 128 || size < direct) && size < 128
        dst.value = size.to_u8!
        return size &+ 1
      end
      return 0 if last > 128
      dst.value = (127 &+ last).to_u8!
      i = 0
      while i < last
        low = i &+ 1 < last ? w[i &+ 1] : 0_u8
        dst[1 &+ (i >> 1)] = (w[i] << 4) | low
        i &+= 2
      end
      direct &+ 1
    end

    # Huffman-encodes *count* bytes as one backward bitstream. Returns its
    # size.
    private def huf_encode(src : UInt8*, count : Int32, dst : UInt8*) : Int32
      codes = @hcode.to_unsafe
      lens = @hbits.to_unsafe
      bb = 0_u64
      bn = 0
      p = dst
      i = count
      while i >= 4
        {% for k in 1..4 %}
          %symbol{k} = src[i &- {{ k }}]
          put_bits(bb, bn, codes[%symbol{k}], lens[%symbol{k}].to_i32!)
        {% end %}
        flush_bits(bb, bn, p)
        i &-= 4
      end
      while i > 0
        i &-= 1
        symbol = src[i]
        put_bits(bb, bn, codes[symbol], lens[symbol].to_i32!)
      end
      flush_bits(bb, bn, p)
      close_bits(bb, bn, p)
      (p - dst).to_i32!
    end

    # --- block output -------------------------------------------------------

    private def literals_header(dst : UInt8*, type : Int32, count : Int32) : Int32
      if count < 32
        dst[0] = (type | (count << 3)).to_u8!
        1
      elsif count < 4096
        value = type | 4 | (count << 4)
        dst[0] = value.to_u8!
        dst[1] = (value >> 8).to_u8!
        2
      else
        value = type | 12 | (count << 4)
        dst[0] = value.to_u8!
        dst[1] = (value >> 8).to_u8!
        dst[2] = (value >> 16).to_u8!
        3
      end
    end

    private def raw_literals(dst : UInt8*) : UInt8*
      dst += literals_header(dst, 0, @nlits)
      @lits.to_unsafe.copy_to(dst, @nlits)
      dst + @nlits
    end

    # Writes the literals section at *dst*: Huffman-compressed if that pays
    # off. Returns its end.
    private def encode_literals(dst : UInt8*) : UInt8*
      count = @nlits
      lits = @lits.to_unsafe
      return raw_literals(dst) if count < 64

      counts = @counts.to_unsafe
      counts.clear(256)
      i = 0
      while i < count
        counts[lits[i]] &+= 1
        i &+= 1
      end
      max = 0_u32
      last = 0
      i = 0
      while i < 256
        c = counts[i]
        if c > 0
          last = i
          max = c if c > max
        end
        i &+= 1
      end
      if max == count
        dst += literals_header(dst, 1, count)
        dst.value = lits.value
        return dst + 1
      end
      # Too flat a histogram to gain anything.
      return raw_literals(dst) if max <= (count >> 7) &+ 4

      limit = Math.min(11, highbit(count &- 1) &- 1)
      limit = Math.max(limit, Math.min(highbit(count) &+ 1, highbit(last) &+ 2))
      limit = limit.clamp(5, 11)
      longest = build_lengths(counts, last &+ 1, limit)

      # Codes go by ascending weight (descending length), then by symbol.
      starts = uninitialized Int32[16]
      ranks = uninitialized Int32[16]
      ranks.fill(0)
      lens = @hbits.to_unsafe
      i = 0
      while i <= last
        ranks.to_unsafe[lens[i]] &+= 1
        i &+= 1
      end
      pos = 0
      length = longest
      while length > 0
        starts.to_unsafe[length] = pos
        pos &+= ranks.to_unsafe[length] << (longest &- length)
        length &-= 1
      end
      codes = @hcode.to_unsafe
      i = 0
      while i <= last
        length = lens[i].to_i32
        if length != 0
          start = starts.to_unsafe[length]
          starts.to_unsafe[length] = start &+ (1 << (longest &- length))
          codes[i] = (start >> (longest &- length)).to_u16!
        end
        i &+= 1
      end

      header = count < 1024 ? 3 : count < 16384 ? 4 : 5
      p = dst + header
      tree = write_tree(p, last, longest)
      return raw_literals(dst) if tree == 0
      p += tree
      if count < 256
        format = 0
        p += huf_encode(lits, count, p)
      else
        format = header &- 2
        jump = p
        p += 6
        segment = (count &+ 3) >> 2
        k = 0
        while k < 3
          size = huf_encode(lits + segment &* k, segment, p)
          jump[k << 1] = size.to_u8!
          jump[(k << 1) &+ 1] = (size >> 8).to_u8!
          p += size
          k &+= 1
        end
        p += huf_encode(lits + segment &* 3, count &- segment &* 3, p)
      end
      packed = (p - (dst + header)).to_i32!
      return raw_literals(dst) if packed >= count &- (count >> 6) &- 2

      width = header == 3 ? 10 : header == 4 ? 14 : 18
      value = 2_u64 | (format.to_u64! << 2) | (count.to_u64! << 4) | (packed.to_u64! << (4 &+ width))
      i = 0
      while i < header
        dst[i] = (value >> (i << 3)).to_u8!
        i &+= 1
      end
      p
    end

    # Picks how the codes counted in *counts* (the highest one being *last*)
    # are compressed: with one repeated symbol, the predefined distribution
    # or one made for this block, which is then written to *dst*. Builds the
    # encoding table. Returns the number of bytes written; the mode and the
    # accuracy log are left in `@plan_mode` and `@plan_log`.
    private def plan_table(counts : UInt32*, last : Int32, total : Int32, default : Int16*, default_count : Int32, default_log : Int32, max_log : Int32, states : UInt16*, symbols : Int32*, dst : UInt8*) : Int32
      if counts[last] == total
        if total > 2 || last >= default_count
          dst.value = last.to_u8!
          states[0] = 0_u16
          states[1] = 0_u16
          symbols[last << 1] = 0
          symbols[(last << 1) &+ 1] = 0
          @plan_mode = 1
          @plan_log = 0
          return 1
        end
      else
        log = Math.min(max_log, highbit(total &- 1) &- 2)
        log = Math.max(log, Math.min(highbit(total) &+ 1, highbit(last) &+ 2))
        log = log.clamp(5, max_log)
        norm = uninitialized Int16[64]
        normalize(counts, last &+ 1, total, log, norm.to_unsafe)
        size = write_ncount(dst, norm.to_unsafe, last &+ 1, log)
        cost = size.to_i64 << 11
        default_cost = last < default_count ? 0_i64 : Int64::MAX
        s = 0
        while s <= last
          c = counts[s].to_i64
          if c > 0
            cost += c * bit_cost(norm.to_unsafe[s].to_i32, log)
            default_cost += c * bit_cost(default[s].to_i32, default_log) if last < default_count
          end
          s &+= 1
        end
        if cost < default_cost
          build_ctable(norm.to_unsafe, last &+ 1, log, states, symbols)
          @plan_mode = 2
          @plan_log = log
          return size
        end
      end
      build_ctable(default, default_count, default_log, states, symbols)
      @plan_mode = 0
      @plan_log = default_log
      0
    end

    # Writes the pending block into `@out` behind room for the block header.
    # Returns its size, or 0 if it is not smaller than the *size* bytes it
    # stands for.
    private def encode_block(size : Int32) : Int32
      start = @out.to_unsafe + 3
      stop = start + size
      p = encode_literals(start)
      return 0 if p + 4 >= stop

      count = @nseq
      if count == 0
        p.value = 0_u8
        return (p + 1 - start).to_i32!
      end
      if count < 128
        p.value = count.to_u8!
        p += 1
      elsif count < 0x7f00
        p[0] = ((count >> 8) &+ 128).to_u8!
        p[1] = count.to_u8!
        p += 2
      else
        p[0] = 255_u8
        p[1] = (count &- 0x7f00).to_u8!
        p[2] = ((count &- 0x7f00) >> 8).to_u8!
        p += 3
      end

      seqs = @seqs.to_unsafe
      ll_code = LL_CODE.to_unsafe
      ml_code = ML_CODE.to_unsafe
      hist = uninitialized UInt32[192]
      hist.fill(0_u32)
      ll_hist = hist.to_unsafe
      of_hist = ll_hist + 64
      ml_hist = ll_hist + 128
      ll_last = of_last = ml_last = 0
      seq = seqs
      last = seqs + (count << 2)
      while seq < last
        ll = seq[0].to_i32!
        lc = ll < 64 ? ll_code[ll].to_i32 : highbit(ll) &+ 19
        ll_hist[lc] &+= 1
        ll_last = lc if lc > ll_last
        ml = seq[1].to_i32! &- 3
        mc = ml < 128 ? ml_code[ml].to_i32 : highbit(ml) &+ 36
        ml_hist[mc] &+= 1
        ml_last = mc if mc > ml_last
        oc = highbit(seq[2].to_i32!)
        of_hist[oc] &+= 1
        of_last = oc if oc > of_last
        seq[3] = (lc | (mc << 8) | (oc << 16)).to_u32!
        seq += 4
      end

      ll_states = @ct_state.to_unsafe + LL_STATE
      of_states = @ct_state.to_unsafe + OF_STATE
      ml_states = @ct_state.to_unsafe + ML_STATE
      ll_symbols = @ct_symbol.to_unsafe + LL_SYMBOL
      of_symbols = @ct_symbol.to_unsafe + OF_SYMBOL
      ml_symbols = @ct_symbol.to_unsafe + ML_SYMBOL
      modes = p
      p += 1
      p += plan_table(ll_hist, ll_last, count, LL_NORM.to_unsafe, 36, 6, 9, ll_states, ll_symbols, p)
      ll_log = @plan_log
      mode = @plan_mode << 6
      p += plan_table(of_hist, of_last, count, OF_NORM.to_unsafe, 29, 5, 8, of_states, of_symbols, p)
      of_log = @plan_log
      mode |= @plan_mode << 4
      p += plan_table(ml_hist, ml_last, count, ML_NORM.to_unsafe, 53, 6, 9, ml_states, ml_symbols, p)
      ml_log = @plan_log
      modes.value = (mode | (@plan_mode << 2)).to_u8!

      # Sequences go in from the last one to the first. What a decoder reads
      # first is written last: per sequence the states (offset, match
      # length, literal length), then the extra bits (literal length, match
      # length, offset).
      ll_base = LL_BASE.to_unsafe
      ll_bits = LL_BITS.to_unsafe
      ml_base = ML_BASE.to_unsafe
      ml_bits = ML_BITS.to_unsafe
      bb = 0_u64
      bn = 0
      ll_state = of_state = ml_state = 0
      seq = last - 4
      codes = seq[3]
      lc = (codes & 0xff).to_i32!
      mc = ((codes >> 8) & 0xff).to_i32!
      oc = (codes >> 16).to_i32!
      fse_first(ml_state, ml_states, ml_symbols, mc)
      fse_first(of_state, of_states, of_symbols, oc)
      fse_first(ll_state, ll_states, ll_symbols, lc)
      put_bits(bb, bn, seq[0] &- ll_base[lc], ll_bits[lc].to_i32!)
      put_bits(bb, bn, seq[1] &- ml_base[mc], ml_bits[mc].to_i32!)
      flush_bits(bb, bn, p)
      put_bits(bb, bn, seq[2] &- (1_u32 << oc), oc)
      flush_bits(bb, bn, p)
      # `@out` has room for any number of sequences a block can have.
      while seq > seqs
        seq -= 4
        codes = seq[3]
        lc = (codes & 0xff).to_i32!
        mc = ((codes >> 8) & 0xff).to_i32!
        oc = (codes >> 16).to_i32!
        fse_put(bb, bn, of_state, of_states, of_symbols, oc)
        fse_put(bb, bn, ml_state, ml_states, ml_symbols, mc)
        fse_put(bb, bn, ll_state, ll_states, ll_symbols, lc)
        put_bits(bb, bn, seq[0] &- ll_base[lc], ll_bits[lc].to_i32!)
        flush_bits(bb, bn, p)
        put_bits(bb, bn, seq[1] &- ml_base[mc], ml_bits[mc].to_i32!)
        put_bits(bb, bn, seq[2] &- (1_u32 << oc), oc)
        flush_bits(bb, bn, p)
      end
      put_bits(bb, bn, ml_state & ((1 << ml_log) &- 1), ml_log)
      put_bits(bb, bn, of_state & ((1 << of_log) &- 1), of_log)
      put_bits(bb, bn, ll_state & ((1 << ll_log) &- 1), ll_log)
      flush_bits(bb, bn, p)
      close_bits(bb, bn, p)
      p < stop ? (p - start).to_i32! : 0
    end
  end
end
