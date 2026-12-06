require_relative "../generated/nanshon"
require_relative "../generated/abi"
require_relative "targets"
require_relative "trace_session"

class Tracer
  def initialize(options)
    @options = options
    @stopping = false
  end

  def stop
    @stopping = true
  end

  # The same observations feed terminal output, JSON Lines and span exporters.
  def each_syscall(task_names: true)
    options = @options
    targets = TraceTargets.new(options.pid)
    begin
      session = TraceSession.new(targets.root)
      Nanshon.open do |bpf|
        bpf.rodata.target_tgid = options.pid
        bpf.rodata.follow_forks = options.follow ? 1 : 0
        bpf.rodata.collector_tgid = Process.pid
        bpf.rodata.include_task_names = task_names ? 1 : 0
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
          if @stopping && !draining
            active[0] = 0
            draining = true
          end
          yield event, session
        end
        bpf.attach!
        targets.enroll(maps, options.follow) { @stopping }
        unless @stopping
          active[0] = 1 # CAPTURING
          warn "nanshon: attached to PID #{options.pid}"
        end
        until @stopping
          break if targets.finished?(maps, options.follow)
          maps.ring_buffer_poll(100)
        end
        active[0] = 0
        maps.ring_buffer_consume
        losses = maps.losses
        warn "nanshon: ring_lost=#{losses[0]} state_lost=#{losses[1]} incomplete=#{losses[2]} tree_lost=#{losses[3]}"
      end
    ensure
      targets.close
    end
  end
end
