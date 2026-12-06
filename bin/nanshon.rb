require_relative "../lib/tracer"
require_relative "../lib/options"
require_relative "../lib/output"
require_relative "../lib/otlp_json"

begin
  options = Options.new(ARGV)
  tracer = Tracer.new(options)
  Signal.trap("INT") { tracer.stop }
  Signal.trap("TERM") { tracer.stop }
  $stdout.sync = true
  if options.format == "otlp-json"
    exporter = OtlpJson.new($stdout)
    tracer.each_syscall { |event, session| exporter.record(event, session) }
    exporter.finish
  else
    tracer.each_syscall(task_names: options.format == "json") do |event, session|
      output = Output.new(event)
      puts(options.format == "json" ? output.json(session) : output.text(options.follow))
    end
  end
rescue StandardError => e
  abort "nanshon: #{e.message}"
end
