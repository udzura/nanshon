require "json"

class Output
  attr_reader :name, :args, :errno, :error

  def initialize(event)
    @event = event
    @name = ABI::CALLS[event.nr] || "sys_#{event.nr}"
    @args = event.args
    @errno = event.ret.between?(-4095, -1) ? -event.ret : 0
    @error = ABI::ERRORS[@errno] || "ERRNO_#{@errno}"
  end

  def text(follow)
    result = if @event.noreturn == 1
               "?"
             elsif @errno > 0
               "-1 #{@error}"
             else
               @event.ret.to_s
             end
    elapsed = format("%d.%09d", @event.duration_ns / 1_000_000_000, @event.duration_ns % 1_000_000_000)
    who = follow ? "#{@event.pid}/#{@event.tid}" : @event.tid.to_s
    "[#{who}] #{@name}(#{arguments}) = #{result} <#{elapsed}>"
  end

  def self.task_name(bytes)
    raw = bytes.byteslice(0, bytes.index("\0") || bytes.bytesize)
    return nil if raw.empty?
    raw.force_encoding("UTF-8").scrub.gsub(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/, "\uFFFD")
  end

  def json(session)
    result = @event.noreturn == 1 ? "null" : @event.ret.to_s
    error = @errno.zero? ? "null" : %("#{@error}")
    start_unix = session.unix_ns(@event.start_ns)
    %({"trace_id":"#{session.trace_id}","root_pid":#{session.root_pid},"root_start_ticks":#{session.root_start_ticks},) +
      %("pid":#{@event.pid},"tid":#{@event.tid},"syscall":"#{@name}","nr":#{@event.nr},) +
      %("program_name":#{JSON.generate(Output.task_name(@event.program_name))},) +
      %("thread_name":#{JSON.generate(Output.task_name(@event.thread_name))},) +
      %("start_ns":#{@event.start_ns},"duration_ns":#{@event.duration_ns},) +
      %("start_unix_ns":#{start_unix},"end_unix_ns":#{start_unix + @event.duration_ns},) +
      %("process_start_ticks":#{@event.process_start_ticks},"clock_ticks_per_second":#{ABI::CLOCK_TICKS},) +
      %("thread_start_boottime_ns":#{@event.thread_start_boottime_ns},"parent_process":#{parent_process},"creator":#{creator},) +
      %("args":[#{@args.join(",")}],"ret":#{result},"errno":#{@errno},"errno_name":#{error}#{details}})
  end

  def captured_bytes
    @event.data.byteslice(0, @event.captured) if captured?
  end

  # Linux int arguments occupy the low 32 bits of a register.
  def fd
    value = @args[0] & 0xffffffff
    value >= 0x80000000 ? value - 0x100000000 : value
  end

  def flags
    bits = @args[2] & 0xffffffff
    names = [%w[O_RDONLY O_WRONLY O_RDWR 0x3][bits & 3]]
    bits &= ~3
    ABI::FLAGS.each do |mask, name|
      if (bits & mask) == mask
        names << name
        bits &= ~mask
      end
    end
    names << "0x#{bits.to_s(16)}" unless bits.zero?
    names.join("|")
  end

  def has_mode?
    bits = @args[2]
    (bits & ABI::CREATE) != 0 || (bits & ABI::TMPFILE) == ABI::TMPFILE
  end

  def mode
    @args[3] & 0xffff
  end

  private

  def parent_process
    return "null" if @event.parent_pid.zero?
    %({"pid":#{@event.parent_pid},"start_ticks":#{@event.parent_start_ticks}})
  end

  def creator
    return "null" if @event.creator_tid.zero?
    start = @event.creator_call_start_ns
    %({"pid":#{@event.creator_pid},"tid":#{@event.creator_tid},"syscall_start_ns":#{start.zero? ? "null" : start.to_s}})
  end

  # Escape bytes individually, including invalid UTF-8 and terminal controls.
  # In JSON a code point in U+0000..U+00FF represents one original byte.
  def quoted(bytes, json)
    text = String.new
    text << '"'
    bytes.each_byte do |byte|
      case byte
      when 10 then text << '\n'
      when 13 then text << '\r'
      when 9 then text << '\t'
      when 34 then text << '\"'
      when 92 then text << '\\\\'
      when 32..126 then text << byte.chr
      else
        text << format(json ? "\\u%04x" : "\\x%02x", byte)
      end
    end
    text << '"'
  end

  def captured?
    @event.unreadable.zero? && (@name != "read" || @errno.zero?)
  end

  def preview
    bytes = captured_bytes
    return "0x#{@args[1].to_s(16)}" unless bytes
    quoted(bytes, false) + (@event.truncated == 1 ? "..." : "")
  end

  def arguments
    case @name
    when "openat"
      directory = fd == -100 ? "AT_FDCWD" : fd.to_s
      suffix = has_mode? ? format(", 0%o", mode) : ""
      "#{directory}, #{preview}, #{flags}#{suffix}"
    when "read", "write"
      "#{fd}, #{preview}, #{@args[2]}"
    when "close"
      fd.to_s
    else
      @args.map { |arg| "0x#{arg.to_s(16)}" }.join(", ")
    end
  end

  def payload(key)
    bytes = captured_bytes
    data = bytes ? quoted(bytes, true) : "null"
    %(,"#{key}":#{data},"truncated":#{@event.truncated == 1},"unreadable":#{@event.unreadable == 1})
  end

  def details
    case @name
    when "openat"
      creation = has_mode? ? mode.to_s : "null"
      %(,"dirfd":#{fd},"flags":"#{flags}","mode":#{creation}) + payload("path")
    when "read", "write"
      %(,"fd":#{fd},"count":#{@args[2]}) + payload("data")
    when "close"
      %(,"fd":#{fd})
    else
      ""
    end
  end
end
