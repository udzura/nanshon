require_relative "../lib/tracer"
require_relative "../lib/options"
require_relative "../lib/output"

begin
  options = Options.new(ARGV)
  tracer = Tracer.new(options)
  Signal.trap("INT") { tracer.stop }
  Signal.trap("TERM") { tracer.stop }
  $stdout.sync = true
  tracer.each_syscall do |event, session|
    output = Output.new(event)
    puts(options.json ? output.json(session) : output.text(options.follow))
  end
rescue StandardError => e
  abort "nanshon: #{e.message}"
end
