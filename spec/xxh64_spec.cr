require "./spec_helper"

describe Zstd::XXH64 do
  it "matches the reference values" do
    Zstd::XXH64.checksum("").should eq(0xEF46DB3751D8E999_u64)
    Zstd::XXH64.checksum("a").should eq(0xD24EC4F1A98C6E5B_u64)
    Zstd::XXH64.checksum("abc").should eq(0x44BC2CF5AD770999_u64)
    Zstd::XXH64.checksum("Nobody inspects the spammish repetition").should eq(0xFBCEA83C8A378BF1_u64)
    Zstd::XXH64.checksum("".to_slice, 1_u64).should_not eq(Zstd::XXH64.checksum(""))
  end

  it "gives the same value however the input is split" do
    data = random_bytes(1000, 9_u32)
    [0, 1, 3, 4, 7, 8, 31, 32, 33, 63, 64, 65, 100, 999, 1000].each do |size|
      expected = Zstd::XXH64.checksum(data[0, size], 7_u64)
      [1, 5, 31, 32, 33, 64, 1000].each do |step|
        hash = Zstd::XXH64.new(7_u64)
        pos = 0
        while pos < size
          count = Math.min(step, size - pos)
          hash.update(data[pos, count])
          pos += count
        end
        hash.value.should eq(expected)
        hash.value.should eq(expected)
      end
    end
  end

  it "starts over on reset" do
    hash = Zstd::XXH64.new
    hash.update("some bytes that are longer than one stripe of 32")
    hash.reset
    hash.update("abc")
    hash.value.should eq(0x44BC2CF5AD770999_u64)
  end

  it "loads without the rest of the shard" do
    crystal = Process.find_executable("crystal") || ""
    pending!("no crystal command") if crystal.empty?
    code = %(require "./src/zstd/xxh64"; print Zstd::XXH64.checksum("abc"); print ' '; print {{ Zstd.has_constant?(:Reader) }})
    output = IO::Memory.new
    status = Process.run(crystal, ["eval", code], output: output, chdir: File.dirname(__DIR__))
    status.success?.should be_true
    output.to_s.should eq("#{0x44BC2CF5AD770999_u64} false")
  end
end
