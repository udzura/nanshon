# Exercise the exporter's fixed-size caches without generating thousands of tasks.
require "stringio"
require_relative "../generated/abi"
require_relative "../lib/otlp_json"

class TestSession
  def trace_id = "1" * 32
  def root_pid = 10
  def root_start_ticks = 10
  def unix_ns(start) = 1_700_000_000_000_000_000 + start
end

Event = Struct.new(:pid, :tid, :nr, :start_ns, :ret, :creator_call_start_ns, keyword_init: true) do
  def args = [0xffffffffffffffff, 0, 0, 0, 0, 0]
  def duration_ns = 1
  def process_start_ticks = pid
  def thread_start_boottime_ns = tid
  def noreturn = 0
  def parent_pid = pid == 10 ? 0 : 10
  def parent_start_ticks = parent_pid
  def creator_pid = creator_call_start_ns.zero? ? 0 : 10
  def creator_tid = creator_pid
end

def event(name, pid, tid, start, ret, creator = 0)
  Event.new(pid: pid, tid: tid, nr: ABI::CALLS.key(name), start_ns: start, ret: ret, creator_call_start_ns: creator)
end

def read_spans(io)
  io.string.lines.map do |line|
    JSON.parse(line)["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
  end
end

io = StringIO.new
exporter = OtlpJson.new(io, group_limit: 3, creator_limit: 1)
session = TestSession.new
[
  event("clone", 10, 10, 11, 20),
  event("clone", 10, 10, 12, 30),
  event("getpid", 20, 20, 13, 20, 11), # The creator has already been evicted.
  event("getpid", 30, 30, 14, 30, 12), # Keep this resolved link across eviction.
  event("clone", 10, 10, 15, 40),
  event("getpid", 40, 40, 16, 40, 15), # Both group tables are full.
  event("getpid", 10, 50, 17, 10, 15), # The process is known, the thread is new.
].each { |e| exporter.record(e, session) }
exporter.finish

spans = read_spans(io)
by_name = {}
spans.each { |span| by_name[span["name"]] = span }
capture = by_name["nanshon capture"]
raise "expired creator" if by_name["thread 20"].key?("links")
raise "resolved creator" unless by_name["thread 30"]["links"][0]["spanId"] == spans[1]["spanId"]
raise "process overflow" unless spans[5]["parentSpanId"] == capture["spanId"]
raise "thread overflow" unless spans[6]["parentSpanId"] == by_name["process 10"]["spanId"]
fallbacks = capture["attributes"].find { |a| a["key"] == "nanshon.ungrouped_syscalls" }
raise "fallback count" unless fallbacks["value"]["intValue"] == "2"
args = spans[0]["attributes"].find { |a| a["key"] == "nanshon.syscall.args" }
raise "unsigned register" unless args["value"]["arrayValue"]["values"][0]["stringValue"] == "0xffffffffffffffff"
io = StringIO.new
exporter = OtlpJson.new(io)
exporter.record(event("getpid", 20, 20, 31, 20), session)
exporter.record(event("getpid", 30, 30, 42, 30), session)
exporter.finish
spans = read_spans(io)
parent = spans.find { |s| s["name"] == "process 10" }
raise "filtered parent" unless parent["attributes"].any? { |a| a["key"] == "nanshon.context_only" && a["value"]["boolValue"] }
raise "parent observation window" unless parent["startTimeUnixNano"] == session.unix_ns(31).to_s &&
                                         parent["endTimeUnixNano"] == session.unix_ns(43).to_s
children = spans.select { |s| s["parentSpanId"] == parent["spanId"] }
raise "filtered parent ancestry" unless children.map { |s| s["name"] }.sort == ["process 20", "process 30"]
puts "nanshon OTLP/JSON limit tests passed"
