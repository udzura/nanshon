class Options
  HELP = <<~TEXT
    Usage: nanshon -p PID [-f] [-e NAME,...] [--min-duration TIME] [--failed-only] [--format FORMAT]

    -p, --pid PID          Trace all threads of one running process
    -f, --follow           Include existing descendants and follow future forks and threads
    -e NAME,...            Include named syscalls (also accepts trace=NAME,...)
    --min-duration TIME    Minimum elapsed time, e.g. 500us, 10ms, 1s (default unit ms)
    -Z, --failed-only      Include only kernel error returns
    --json, --jsonl        Emit one nanshon JSON object per completed syscall
    --otlp-json            Stream OpenTelemetry trace data as OTLP/JSON lines
    --format FORMAT        Select text (default), json, or otlp-json
    -h, --help             Show this help
  TEXT

  attr_reader :pid, :numbers, :min_us, :failed, :format, :follow

  def initialize(argv)
    @pid = 0
    @numbers = []
    @min_us = 0
    @failed = false
    @follow = false
    @format = nil
    until argv.empty?
      flag = argv.shift
      case flag
      when "-h", "--help"
        puts HELP
        exit 0
      when "-p", "--pid"
        raise "specify one PID" unless @pid.zero?
        value = argument(argv, flag)
        unless /\A[0-9]{1,10}\z/.match?(value) && value.to_i.between?(1, 0x7fffffff)
          raise "invalid PID: #{value}"
        end
        @pid = value.to_i
      when "-f", "--follow", "--follow-forks"
        @follow = true
      when "-e"
        names = argument(argv, flag).delete_prefix("trace=")
        raise "expected syscall names" if names.empty?
        names.split(",", -1).each do |name|
          number = ABI::CALLS.key(name)
          raise "unknown syscall: #{name.inspect}" if number.nil?
          @numbers << number
        end
      when "--min-duration"
        value = argument(argv, flag)
        raise "invalid duration: #{value}" unless /\A[0-9]{1,10}(us|ms|s)?\z/.match?(value)
        scale = 1000
        scale = 1 if value.end_with?("us")
        scale = 1_000_000 if value.end_with?("s") && !value.end_with?("ms", "us")
        @min_us = value.to_i * scale
        raise "duration exceeds 4294967295us" if @min_us > 0xffffffff
      when "--failed-only", "-Z"
        @failed = true
      when "--json", "--jsonl"
        select_format("json")
      when "--otlp-json"
        select_format("otlp-json")
      when "--format"
        select_format(argument(argv, flag))
      when /\A--format=/
        select_format(flag.delete_prefix("--format="))
      else
        raise "unknown option: #{flag} (see --help)"
      end
    end
    @format ||= "text"
    raise "expected -p PID (see --help)" if @pid.zero?
    raise "cannot trace nanshon itself" if @pid == Process.pid
  end

  def select_format(value)
    raise "unknown output format: #{value}" unless %w[text json otlp-json].include?(value)
    raise "conflicting output formats: #{@format} and #{value}" if @format && @format != value
    @format = value
  end

  def argument(argv, flag)
    raise "missing value for #{flag}" if argv.empty?
    argv.shift
  end
end
