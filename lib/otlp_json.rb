require "json"
require "base64"
require "securerandom"
require_relative "output"

# OTLP file encoding. Each line is independently consumable as a trace request.
class OtlpJson
  class Group
    attr_reader :id, :event, :first, :last
    attr_accessor :creator_span_id

    def initialize(id, event, first, last)
      @id, @event, @first, @last = id, event, first, last
      @creator_span_id = nil
    end

    def observe(first, last, event = nil)
      # A blocking call can arrive after a later entry has observed an exec or rename.
      @event = event if event && event.start_ns > @event.start_ns
      @first = first if first < @first
      @last = last if last > @last
    end
  end

  def initialize(io, group_limit: 8192, creator_limit: 4096)
    @io = io
    @group_limit = group_limit
    @creator_limit = creator_limit
    @processes = {}
    @threads = {}
    @recent_creators = {}
    @waiting = {}
    @capture = nil
    @ungrouped = 0
  end

  def record(event, session)
    first = session.unix_ns(event.start_ns)
    last = first + event.duration_ns
    @session = session
    @capture ||= Group.new(span_id, event, first, last)
    @capture.observe(first, last)

    key = process_key(event.pid, event.process_start_ticks)
    process = observe(@processes, key, event, first, last)
    if process
      # A non-leader exec can inherit both the former leader's TID and birth time.
      thread_key = "#{key}/#{event.tid}/#{event.thread_start_boottime_ns}/" +
                   "#{event.creator_pid}/#{event.creator_tid}/#{event.creator_call_start_ns}"
      thread = observe(@threads, thread_key, event, first, last) { |group| bind_creator(group) }
    end
    @ungrouped += 1 unless thread

    call = Output.new(event)
    id = span_id
    parent = thread || process || @capture
    emit(call.name, id, parent.id, first, last, syscall_attributes(call, event),
         error: call.errno.zero? ? nil : call.error)
    if event.ret > 0 && %w[fork vfork clone clone3].include?(call.name)
      remember_creator("#{event.pid}/#{event.tid}/#{event.start_ns}", id)
    end
  end

  def finish
    return unless @capture
    @threads.each_value { |group| emit_thread(group) }
    parents = parents_without_calls
    @processes.each_value { |group| emit_process(group, parents) }
    parents.each_value do |group|
      child = group.event
      attrs = [integer("process.pid", child.parent_pid), integer("nanshon.process.start_ticks", child.parent_start_ticks),
               attribute("nanshon.context_only", "boolValue", true)]
      emit("process #{child.parent_pid}", group.id, @capture.id, group.first, group.last, attrs)
    end
    attrs = [integer("nanshon.root.pid", @session.root_pid), integer("nanshon.root.start_ticks", @session.root_start_ticks),
             integer("nanshon.clock_ticks_per_second", ABI::CLOCK_TICKS), integer("nanshon.ungrouped_syscalls", @ungrouped)]
    emit("nanshon capture", @capture.id, nil, @capture.first, @capture.last, attrs)
    @capture = nil
    @ungrouped = 0
    @threads.clear
    @processes.clear
    @recent_creators.clear
    @waiting.clear
  end

  private

  def emit_thread(group)
    e = group.event
    process = @processes[process_key(e.pid, e.process_start_ticks)]
    attrs = [integer("process.pid", e.pid), integer("thread.id", e.tid),
             integer("nanshon.thread.start_boottime_ns", e.thread_start_boottime_ns)]
    unless e.creator_tid.zero?
      attrs << integer("nanshon.creator.pid", e.creator_pid)
      attrs << integer("nanshon.creator.tid", e.creator_tid)
      attrs << integer("nanshon.creator.syscall_start_ns", e.creator_call_start_ns) unless e.creator_call_start_ns.zero?
    end
    program = Output.task_name(e.program_name)
    thread = Output.task_name(e.thread_name)
    add_names(attrs, program, thread)
    emit(task_label("thread #{e.tid}", program, thread), group.id, process.id,
         group.first, group.last, attrs, link: group.creator_span_id)
  end

  # A filtered parent may be known only from records emitted by its children.
  def parents_without_calls
    parents = {}
    @processes.each_value do |group|
      child = group.event
      next if child.parent_pid.zero?
      key = process_key(child.parent_pid, child.parent_start_ticks)
      next if @processes.key?(key)
      if (parent = parents[key])
        parent.observe(group.first, group.last)
      elsif @processes.size + parents.size < @group_limit
        parents[key] = Group.new(span_id, child, group.first, group.last)
      end
    end
    parents
  end

  def emit_process(group, parents)
    e = group.event
    attrs = [integer("process.pid", e.pid), integer("nanshon.process.start_ticks", e.process_start_ticks)]
    parent = @capture
    unless e.parent_pid.zero?
      key = process_key(e.parent_pid, e.parent_start_ticks)
      parent = @processes[key] || parents[key] || @capture
      attrs << integer("process.parent_pid", e.parent_pid)
      attrs << integer("nanshon.parent.start_ticks", e.parent_start_ticks)
    end
    program = Output.task_name(e.program_name)
    add_names(attrs, program)
    emit(task_label("process #{e.pid}", program), group.id, parent.id, group.first, group.last, attrs)
  end

  def add_names(attrs, program, thread = nil)
    attrs << attribute("process.executable.name", "stringValue", program) if program
    attrs << attribute("thread.name", "stringValue", thread) if thread
  end

  def task_label(label, program, thread = nil)
    names = [program, thread].compact.uniq
    names.empty? ? label : "#{label} (#{names.join(' / ')})"
  end

  def span_id
    loop do
      id = SecureRandom.hex(8)
      return id unless id == "0000000000000000"
    end
  end

  def process_key(pid, ticks)
    "#{pid}/#{ticks}"
  end

  def observe(groups, key, event, first, last)
    group = groups[key]
    if group
      group.observe(first, last, event)
    elsif groups.size < @group_limit
      group = Group.new(span_id, event, first, last)
      groups[key] = group
      yield group if block_given?
    end
    group
  end

  # Either the child or its creating syscall may reach the reader first.
  def bind_creator(group)
    e = group.event
    return if e.creator_call_start_ns.zero?
    key = "#{e.creator_pid}/#{e.creator_tid}/#{e.creator_call_start_ns}"
    if (id = @recent_creators[key])
      group.creator_span_id = id
    else
      (@waiting[key] ||= []) << group
    end
  end

  def remember_creator(key, id)
    waiting = @waiting.delete(key)
    waiting.each { |group| group.creator_span_id = id } if waiting
    return if @creator_limit.zero?
    @recent_creators.shift if @recent_creators.size >= @creator_limit
    @recent_creators[key] = id
  end

  def attribute(key, type, value)
    {"key" => key, "value" => {type => value}}
  end

  # OTLP's intValue is signed int64, encoded as a decimal JSON string.
  def integer(key, value)
    attribute(key, "intValue", value.to_s)
  end

  def syscall_attributes(call, e)
    registers = call.args.map { |arg| {"stringValue" => "0x#{arg.to_s(16)}"} }
    attrs = [integer("process.pid", e.pid), integer("thread.id", e.tid),
             integer("nanshon.process.start_ticks", e.process_start_ticks),
             integer("nanshon.thread.start_boottime_ns", e.thread_start_boottime_ns),
             integer("nanshon.syscall.number", e.nr), integer("nanshon.syscall.start_ns", e.start_ns),
             attribute("nanshon.syscall.args", "arrayValue", {"values" => registers})]
    add_names(attrs, Output.task_name(e.program_name), Output.task_name(e.thread_name))
    if e.noreturn == 1
      attrs << attribute("nanshon.syscall.noreturn", "boolValue", true)
    else
      attrs << integer("nanshon.syscall.return", e.ret)
    end
    unless call.errno.zero?
      attrs << integer("nanshon.syscall.errno", call.errno)
      attrs << attribute("error.type", "stringValue", call.error)
    end
    case call.name
    when "openat"
      attrs << integer("nanshon.syscall.dirfd", call.fd)
      attrs << attribute("nanshon.syscall.flags", "stringValue", call.flags)
      attrs << integer("nanshon.syscall.mode", call.mode) if call.has_mode?
    when "read", "write"
      attrs << integer("nanshon.syscall.fd", call.fd)
      attrs << attribute("nanshon.syscall.count", "stringValue", call.args[2].to_s)
    when "close"
      attrs << integer("nanshon.syscall.fd", call.fd)
    end
    if %w[read write openat].include?(call.name)
      bytes = call.captured_bytes
      if bytes
        key = call.name == "openat" ? "nanshon.syscall.path" : "nanshon.syscall.data"
        attrs << attribute(key, "bytesValue", Base64.strict_encode64(bytes))
      end
      attrs << attribute("nanshon.syscall.truncated", "boolValue", e.truncated == 1)
      attrs << attribute("nanshon.syscall.unreadable", "boolValue", e.unreadable == 1)
    end
    attrs
  end

  def emit(name, id, parent, first, last, attrs, error: nil, link: nil)
    span = {"traceId" => @session.trace_id, "spanId" => id, "name" => name, "kind" => 1,
            "startTimeUnixNano" => first.to_s, "endTimeUnixNano" => last.to_s, "attributes" => attrs}
    span["parentSpanId"] = parent if parent
    span["status"] = {"code" => 2, "message" => error} if error
    span["links"] = [{"traceId" => @session.trace_id, "spanId" => link}] if link
    scope = {"scope" => {"name" => "nanshon"}, "spans" => [span]}
    resource = {"attributes" => [attribute("service.name", "stringValue", "nanshon")]}
    @io.puts(JSON.generate({"resourceSpans" => [{"resource" => resource, "scopeSpans" => [scope]}]}))
  end
end
