# frozen_string_literal: true

require "json"
require "net/http"
require_relative "test_helper"

class WebBridgeTest < Minitest::Test
  def make_pair
    ali_id = Ulak::Identity.generate(alias_name: "ali")
    ayse_id = Ulak::Identity.generate(alias_name: "ayse")
    ali = Ulak::Node.new(identity: ali_id, host: "127.0.0.1", port: 0, lan_discovery: false).start
    ayse = Ulak::Node.new(identity: ayse_id, host: "127.0.0.1", port: 0, lan_discovery: false).start
    b_ali = Ulak::WebBridge.new(node: ali, ui_host: "127.0.0.1", ui_port: 0).start
    b_ayse = Ulak::WebBridge.new(node: ayse, ui_host: "127.0.0.1", ui_port: 0).start
    [ali, ayse, b_ali, b_ayse]
  end

  def http_get(port, path, headers = {})
    Net::HTTP.start("127.0.0.1", port) do |http|
      req = Net::HTTP::Get.new(path)
      headers.each { |k, v| req[k] = v }
      http.request(req)
    end
  end

  def http_post(port, path, payload, headers = {})
    Net::HTTP.start("127.0.0.1", port) do |http|
      req = Net::HTTP::Post.new(path, { "Content-Type" => "application/json" }.merge(headers))
      req.body = JSON.generate(payload)
      http.request(req)
    end
  end

  def test_api_state_connect_message_verify_sse_and_origin_guard
    ali, ayse, b_ali, b_ayse = make_pair

    # 1. Origin guard blocks foreign websites
    bad = http_get(b_ali.ui_port, "/api/state", { "Origin" => "https://evil.example" })
    assert_equal "403", bad.code

    # 2. Initial state
    state_res = http_get(b_ali.ui_port, "/api/state")
    assert_equal "200", state_res.code
    state = JSON.parse(state_res.body)
    assert_equal "ali", state["identity"]["alias"]
    assert_empty state["peers"]

    # 3. Connect Ali -> Ayşe via HTTP API
    conn_res = http_post(b_ali.ui_port, "/api/connect", { "addr" => "127.0.0.1:#{ayse.port}" })
    assert_equal "200", conn_res.code
    assert_equal ayse.identity.node_id, JSON.parse(conn_res.body)["peer"]["node_id"]
    assert wait_until { ayse.connected_peers.include?(ali.identity.node_id) }

    # 4. Subscribe Ayşe SSE stream and receive message live
    sse_events = []
    sse_sock = TCPSocket.new("127.0.0.1", b_ayse.ui_port)
    sse_sock.write("GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sse_thread = Thread.new do
      buf = +""
      while (chunk = sse_sock.readpartial(4096))
        buf << chunk.force_encoding(Encoding::UTF_8)
        while (idx = buf.index("\n\n"))
          block = buf.slice!(0, idx + 2)
          sse_events << block if block.include?("event: message")
        end
      end
    rescue IOError, EOFError, SystemCallError
      nil
    end
    sleep 0.1

    msg_res = http_post(b_ali.ui_port, "/api/messages", { "to" => ayse.identity.node_id, "body" => "GUI üstünden selam!" })
    assert_equal "200", msg_res.code
    msg_id = JSON.parse(msg_res.body)["msg_id"]

    assert wait_until { sse_events.any? { |ev| ev.include?("GUI üstünden selam!") } }
    assert wait_until {
      st = JSON.parse(http_get(b_ali.ui_port, "/api/state").body)
      list = st["messages"][ayse.identity.node_id] || []
      list.any? { |m| m["msg_id"] == msg_id && m["acked"] == true }
    }

    # 5. Verify peer
    ver_res = http_post(b_ali.ui_port, "/api/verify", { "node_id" => ayse.identity.node_id })
    assert_equal "200", ver_res.code
    st_after = JSON.parse(http_get(b_ali.ui_port, "/api/state").body)
    peer = st_after["peers"].find { |p| p["node_id"] == ayse.identity.node_id }
    assert_equal true, peer["verified"]

    # 6. Static built index.html served when dist exists
    root_res = http_get(b_ali.ui_port, "/")
    if File.file?(File.expand_path("../gui/dist/index.html", __dir__))
      assert_equal "200", root_res.code
      assert_includes root_res.body, "Ulak"
    else
      assert_equal "503", root_res.code
    end

    # 7. Path traversal rejected
    trav = http_get(b_ali.ui_port, "/../lib/ulak.rb")
    assert_includes %w[404 503], trav.code
  ensure
    sse_sock&.close unless sse_sock&.closed?
    sse_thread&.join(1)
    b_ali&.stop
    b_ayse&.stop
    ali&.stop
    ayse&.stop
  end
end
