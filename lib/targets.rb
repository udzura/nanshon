module Linux
  ffi_func :pidfd_open, [:int, :uint], :int
  ffi_func :close, [:int], :int

  def self.ready_count(pollfds, count)
    loop do
      rc = Melocore.poll(pollfds, count, 0)
      return rc if rc >= 0
      errno = Melocore.read_errno(Melocore.__errno_location)
      Melocore.check("poll pidfds", -errno) unless errno == 4 # EINTR
    end
  end
end

# Pin one initial thread group. A process disappearing during discovery is normal.
class SeedProcess
  attr_reader :pid, :fd, :origin

  def initialize(pid, fd, origin)
    @pid = pid
    @fd = fd
    @origin = origin
  end

  def self.stat_fields(pid)
    # comm (field 2) can contain spaces, newlines and closing parentheses.
    stat = File.read("/proc/#{pid}/stat")
    stat[(stat.rindex(")") + 2)..-1].split
  end

  def self.parent_pid(pid)
    stat_fields(pid)[1].to_i
  rescue SystemCallError => e
    # A system-wide procfs scan can encounter vanished or hidden processes.
    raise unless [1, 2, 3, 13].include?(e.errno)
    nil
  end

  def self.pin(pid, parent)
    fd = Linux.pidfd_open(pid, 0)
    if fd < 0
      errno = Melocore.read_errno(Melocore.__errno_location)
      return nil if errno == 3 # ESRCH
      raise "cannot open PID #{pid} (#{ABI::ERRORS[errno] || errno.to_s})"
    end

    keep = false
    begin
      fields = stat_fields(pid)
      return nil if parent && fields[1].to_i != parent.pid
      origin = Nanshon::TaskOrigin.new(start_ticks: fields[19].to_i,
        parent_pid: parent ? parent.pid : 0,
        parent_start_ticks: parent ? parent.origin.start_ticks : 0)
      seed = new(pid, fd, origin)
      return nil if seed.exited? || (parent && parent.exited?)
      keep = true
      seed
    rescue SystemCallError => e
      raise unless e.errno == 2 || e.errno == 3
      nil
    ensure
      Linux.close(fd) unless keep
    end
  end

  def exited?
    pollfd = IO::Buffer.new(8)
    pollfd.set_value(:s32, 0, @fd)
    pollfd.set_value(:s16, 4, 1) # POLLIN
    Linux.ready_count(pollfd, 1) > 0
  end

  def enroll(seeds)
    return if exited?
    seeds[@pid] = @origin
    # The last task may have run its exit hook just before this map update.
    seeds.delete(@pid) if exited?
  end

  def close
    Linux.close(@fd) if @fd >= 0
    @fd = -1
  end
end

class TraceTargets
  attr_reader :root

  def initialize(pid)
    root = SeedProcess.pin(pid, nil)
    raise "PID #{pid} has exited" unless root
    @root = root
    @seeds = [root]
    @remaining = 1
  end

  def enroll(maps, follow)
    maps.active[0] = 2 # DISCOVERING
    @root.enroll(maps.seeds)
    discover(maps.seeds) { yield } if follow
    @remaining = @seeds.size
    @pollfds = IO::Buffer.new(8 * @remaining)
    @seeds.each_with_index do |seed, index|
      @pollfds.set_value(:s32, index * 8, seed.fd)
      @pollfds.set_value(:s16, index * 8 + 4, 1)
    end
  end

  def finished?(maps, follow)
    if @remaining > 0 && Linux.ready_count(@pollfds, @seeds.size) > 0
      @seeds.each_with_index do |seed, index|
        next if seed.fd < 0 || @pollfds.get_value(:s16, index * 8 + 6).zero?
        maps.seeds.delete(seed.pid)
        seed.close
        @pollfds.set_value(:s32, index * 8, -1)
        @remaining -= 1
      end
    end
    @remaining.zero? && (!follow || maps.live_tasks[0].zero?)
  end

  def close
    @seeds.each { |seed| seed.close }
  end

  private

  # Every group at this depth is enrolled before the scan. Its subsequent
  # forks are covered in BPF, including those from a non-leader thread.
  def discover(seed_map)
    seen = {@root.pid => true, Process.pid => true}
    parents = {@root.pid => @root}
    until parents.empty?
      children = {}
      Dir.glob("/proc/[0-9]*").each do |path|
        return if yield
        pid = File.basename(path).to_i
        next if seen.key?(pid)
        parent = parents[SeedProcess.parent_pid(pid)]
        next unless parent
        child = SeedProcess.pin(pid, parent)
        next unless child
        @seeds << child
        seen[pid] = true
        child.enroll(seed_map)
        children[pid] = child
      end
      parents = children
    end
  end
end
