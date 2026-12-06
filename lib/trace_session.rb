require "securerandom"

# Shared by every observation in one attach, including surviving descendants.
class TraceSession
  attr_reader :trace_id, :root_pid, :root_start_ticks

  def initialize(root)
    @root_pid = root.pid
    @root_start_ticks = root.origin.start_ticks
    @trace_id = SecureRandom.hex(16)
    @trace_id = SecureRandom.hex(16) while @trace_id == "0" * 32

    # bpf_ktime_get_ns and host CLOCK_MONOTONIC share a time base.
    before = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
    wall = Process.clock_gettime(Process::CLOCK_REALTIME, :nanosecond)
    after = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
    @epoch_offset = wall - (before + (after - before) / 2)
  end

  def unix_ns(monotonic_ns)
    @epoch_offset + monotonic_ns
  end
end
