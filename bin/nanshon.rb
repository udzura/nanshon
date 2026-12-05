require_relative "../generated/nanshon"
require_relative "../generated/abi"
require_relative "../lib/options"
require_relative "../lib/output"

module Linux
  ffi_func :pidfd_open, [:int, :uint], :int
  ffi_func :close, [:int], :int
end

def trace(options, pidfd)
  # pidfd becomes readable after the last thread in the process exits.
  target = IO::Buffer.new(8)
  target.set_value(:s32, 0, pidfd)
  target.set_value(:s16, 4, 1)
  stopping = false
  Signal.trap("INT") { stopping = true }
  Signal.trap("TERM") { stopping = true }
  $stdout.sync = true
  Nanshon.open do |bpf|
    bpf.rodata.target_tgid = options.pid
    bpf.rodata.filter_names = options.numbers.empty? ? 0 : 1
    bpf.rodata.min_us = options.min_us
    bpf.rodata.failed_only = options.failed ? 1 : 0
    bpf.load!
    maps = bpf.maps
    options.numbers.each { |number| maps.selected[number] = 1 }
    active = maps.active
    draining = false
    maps.events.typed.open_ring_buffer do |event|
      # A busy producer can keep a single poll running after Ctrl-C.
      if stopping && !draining
        active[0] = 0
        draining = true
      end
      output = Output.new(event)
      puts(options.json ? output.json(options.pid) : output.text)
    end
    bpf.attach!
    active[0] = 1
    warn "nanshon: attached to PID #{options.pid}"
    until stopping
      rc = Melocore.poll(target, 1, 0)
      break if rc > 0
      if rc < 0
        errno = Melocore.read_errno(Melocore.__errno_location)
        Melocore.check("poll pidfd", -errno) unless errno == 4
      end
      maps.ring_buffer_poll(100)
    end
    active[0] = 0
    maps.ring_buffer_consume
    losses = maps.losses
    warn "nanshon: ring_lost=#{losses[0]} state_lost=#{losses[1]} incomplete=#{losses[2]}"
  end
end

begin
  options = Options.new(ARGV)
  pidfd = Linux.pidfd_open(options.pid, 0)
  if pidfd < 0
    errno = Melocore.read_errno(Melocore.__errno_location)
    raise "cannot open PID #{options.pid} (#{ABI::ERRORS[errno] || errno.to_s})"
  end
  begin
    trace(options, pidfd)
  ensure
    Linux.close(pidfd)
  end
rescue StandardError => e
  abort "nanshon: #{e.message}"
end
