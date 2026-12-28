# frozen_string_literal: true

require "json"
require "socket"
require "time"

module Ulak
  class WebBridge
    MAX_EVENTS = 80
    MAX_HEADER_BYTES = 16_384
    MAX_BODY_BYTES = 262_144

    MIME_TYPES = {
      ".html" => "text/html; charset=utf-8",
      ".js" => "application/javascript; charset=utf-8",
      ".mjs" => "application/javascript; charset=utf-8",
      ".css" => "text/css; charset=utf-8",
      ".json" => "application/json; charset=utf-8",
      ".svg" => "image/svg+xml",
      ".png" => "image/png",
      ".ico" => "image/x-icon",
      ".woff2" => "font/woff2",
      ".woff" => "font/woff",
      ".ttf" => "font/ttf"
    }.freeze

    attr_reader :ui_host, :ui_port

    def initialize(node:, ui_host: "127.0.0.1", ui_port: 7400, static_dir: nil)
      @node = node
      @ui_host = ui_host
      @requested_port = ui_port.to_i
      @ui_port = @requested_port
      @static_dir = File.expand_path(static_dir || File.expand_path("../../gui/dist", __dir__))

      @mutex = Mutex.new
      @messages = {}       # peer_id => [ { "msg_id", "direction", "body", "sent_at", "acked" } ]
      @events = []         # [ { "time", "text" } ]
      @sse_clients = []    # [ TCPSocket ]
      @threads = []
      @threads_mutex = Mutex.new
      @server = nil
      @running = false
    end

    def start
      return self if @running

      hook_node_callbacks
      @server = TCPServer.new(@ui_host, @requested_port)
      @ui_port = @server.addr[1]
      @running = true
      push_event("Arayüz köprüsü hazır: http://#{@ui_host}:#{@ui_port}")

      track_thread(Thread.new { accept_loop })
      self
    end

    def stop
      return unless @running

      @running = false
      @server&.close unless @server&.closed?

      clients = @mutex.synchronize do
        list = @sse_clients.dup
        @sse_clients.clear
        list
      end
      clients.each { |sock| close_quietly(sock) }

      threads = @threads_mutex.synchronize do
        list = @threads.dup
        @threads.clear
        list
      end
      threads.each do |t|
        t.join(1.0)
        t.kill if t.alive?
      end
    end

    def state_snapshot
      connected = @node.connected_peers
      my_id = @node.identity.node_id
      addr_map = Hash.new { |h, k| h[k] = [] }
      @node.store.known_addrs(exclude_id: my_id).each do |entry|
        addr_map[entry["node_id"]] << entry["addr"]
      end

      peers = @node.store.all_cards
                   .reject { |c| c["node_id"] == my_id }
                   .map do |c|
                     id = c["node_id"]
                     {
                       "node_id" => id,
                       "alias" => c["alias"],
                       "fingerprint" => Crypto.fingerprint(id),
                       "connected" => connected.include?(id),
                       "verified" => @node.store.verified?(id),
                       "addrs" => addr_map[id]
                     }
                   end
                   .sort_by { |p| [p["connected"] ? 0 : 1, p["alias"].downcase] }

      messages_copy, events_copy = @mutex.synchronize do
        [
          @messages.transform_values { |list| list.map(&:dup) },
          @events.map(&:dup)
        ]
      end

      {
        "identity" => {
          "alias" => @node.identity.alias_name,
          "node_id" => my_id,
          "fingerprint" => @node.identity.fingerprint,
          "host" => @node.host,
          "port" => @node.port
        },
        "peers" => peers,
        "messages" => messages_copy,
        "events" => events_copy
      }
    end

    private

    def hook_node_callbacks
      prev_msg = @node.on_message
      prev_ack = @node.on_ack
      prev_peer = @node.on_peer
      prev_event = @node.on_event

      @node.on_message = lambda do |msg|
        record_incoming_message(msg)
        prev_msg&.call(msg)
      end
      @node.on_ack = lambda do |msg_id, sender_card|
        record_ack(msg_id, sender_card)
        prev_ack&.call(msg_id, sender_card)
      end
      @node.on_peer = lambda do |card|
        prev_peer&.call(card)
        broadcast_sse("peer", card)
        broadcast_sse("state", state_snapshot)
      end
      @node.on_event = lambda do |text|
        push_event(text)
        prev_event&.call(text)
      end
    end

    def record_incoming_message(msg)
      peer_id = msg["sender_id"]
      entry = {
        "msg_id" => msg["msg_id"],
        "direction" => "in",
        "body" => msg["body"],
        "sent_at" => msg["sent_at"],
        "acked" => true
      }
      @mutex.synchronize do
        (@messages[peer_id] ||= []) << entry
      end
      broadcast_sse("message", { "peer_id" => peer_id, "message" => entry })
      broadcast_sse("state", state_snapshot)
    end

    def record_ack(msg_id, sender_card)
      peer_id = sender_card["node_id"]
      found = false
      @mutex.synchronize do
        list = @messages[peer_id]
        if list
          item = list.find { |m| m["msg_id"] == msg_id }
          if item
            item["acked"] = true
            found = true
          end
        end
      end
      push_event("Teslim onayı: #{sender_card["alias"]} (#{msg_id[0, 8]})")
      broadcast_sse("ack", { "peer_id" => peer_id, "msg_id" => msg_id }) if found
      broadcast_sse("state", state_snapshot)
    end

    def push_event(text)
      entry = { "time" => Time.now.to_i, "text" => text.to_s }
      @mutex.synchronize do
        @events << entry
        @events.shift(@events.size - MAX_EVENTS) if @events.size > MAX_EVENTS
      end
      broadcast_sse("event", entry)
    end

    def broadcast_sse(event_name, payload)
      frame = "event: #{event_name}\ndata: #{JSON.generate(payload)}\n\n"
      dead = []
      clients = @mutex.synchronize { @sse_clients.dup }
      clients.each do |sock|
        begin
          sock.write(frame)
          sock.flush
        rescue IOError, SystemCallError
          dead << sock
        end
      end
      return if dead.empty?

      @mutex.synchronize do
        dead.each do |sock|
          @sse_clients.delete(sock)
          close_quietly(sock)
        end
      end
    end

    def accept_loop
      while @running
        begin
          sock = @server.accept
        rescue IOError, Errno::EBADF
          break unless @running
          next
        end

        track_thread(Thread.new { handle_client(sock) })
      end
    end

    def handle_client(sock)
      req = read_http_request(sock)
      return close_quietly(sock) unless req

      unless allowed_origin?(req[:headers]["origin"])
        send_json(sock, 403, { "error" => "İzin verilmeyen kaynak (Origin)" })
        return close_quietly(sock)
      end

      method = req[:method]
      path = req[:path]

      case [method, path]
      when ["GET", "/api/state"]
        send_json(sock, 200, state_snapshot)
      when ["GET", "/api/events"]
        return serve_sse(sock)
      when ["POST", "/api/connect"]
        handle_api_connect(sock, req[:body])
      when ["POST", "/api/messages"]
        handle_api_message(sock, req[:body])
      when ["POST", "/api/verify"]
        handle_api_verify(sock, req[:body])
      else
        if method == "GET" && !path.start_with?("/api/")
          serve_static(sock, path)
        else
          send_json(sock, 404, { "error" => "Uç nokta bulunamadı" })
        end
      end
      close_quietly(sock)
    rescue IOError, SystemCallError
      close_quietly(sock)
    rescue StandardError => e
      send_json(sock, 500, { "error" => e.message }) rescue nil
      close_quietly(sock)
    end

    def handle_api_connect(sock, raw_body)
      data = parse_json_body(raw_body)
      addr = data["addr"].to_s.strip
      host, port = split_host_port(addr)
      unless host && port
        return send_json(sock, 400, { "error" => "Adres host:port biçiminde olmalı" })
      end

      card = @node.connect(host, port)
      broadcast_sse("state", state_snapshot)
      send_json(sock, 200, {
        "ok" => true,
        "peer" => {
          "node_id" => card["node_id"],
          "alias" => card["alias"],
          "fingerprint" => Crypto.fingerprint(card["node_id"])
        }
      })
    rescue JSON::ParserError, ArgumentError => e
      send_json(sock, 400, { "error" => e.message })
    rescue Error, SystemCallError, IOError => e
      send_json(sock, 502, { "error" => "Bağlantı başarısız: #{e.message}" })
    end

    def handle_api_message(sock, raw_body)
      data = parse_json_body(raw_body)
      to = data["to"].to_s.strip
      body = data["body"].to_s
      if to.empty? || body.strip.empty?
        return send_json(sock, 400, { "error" => "Alıcı ve mesaj metni boş olamaz" })
      end

      card = @node.store.find_peer(to)
      unless card
        return send_json(sock, 404, { "error" => "Eş bulunamadı: #{to}" })
      end

      sent_at = Time.now.to_i
      msg_id = @node.send_message(card["node_id"], body)
      entry = {
        "msg_id" => msg_id,
        "direction" => "out",
        "body" => body,
        "sent_at" => sent_at,
        "acked" => false
      }
      @mutex.synchronize do
        (@messages[card["node_id"]] ||= []) << entry
      end
      broadcast_sse("message", { "peer_id" => card["node_id"], "message" => entry })
      broadcast_sse("state", state_snapshot)
      send_json(sock, 200, { "msg_id" => msg_id, "sent_at" => sent_at, "peer_id" => card["node_id"] })
    rescue JSON::ParserError, ArgumentError, TrustError => e
      send_json(sock, 400, { "error" => e.message })
    rescue Error, SystemCallError, IOError => e
      send_json(sock, 502, { "error" => "Mesaj gönderilemedi: #{e.message}" })
    end

    def handle_api_verify(sock, raw_body)
      data = parse_json_body(raw_body)
      node_id = data["node_id"].to_s.strip
      unless @node.store.mark_verified(node_id)
        return send_json(sock, 404, { "error" => "Eş bulunamadı" })
      end

      push_event("Parmak izi doğrulandı: #{Crypto.fingerprint(node_id)}")
      broadcast_sse("state", state_snapshot)
      send_json(sock, 200, { "ok" => true, "node_id" => node_id })
    rescue JSON::ParserError => e
      send_json(sock, 400, { "error" => e.message })
    end

    def serve_sse(sock)
      header = [
        "HTTP/1.1 200 OK",
        "Content-Type: text/event-stream; charset=utf-8",
        "Cache-Control: no-cache",
        "Connection: keep-alive",
        "X-Accel-Buffering: no",
        "\r\n"
      ].join("\r\n")
      sock.write(header)
      sock.write("event: state\ndata: #{JSON.generate(state_snapshot)}\n\n")
      sock.flush

      @mutex.synchronize { @sse_clients << sock }

      while @running && !sock.closed?
        sleep 15
        break unless @running

        sock.write(": ping\n\n")
        sock.flush
      end
    rescue IOError, SystemCallError
      nil
    ensure
      @mutex.synchronize { @sse_clients.delete(sock) }
      close_quietly(sock)
    end

    def serve_static(sock, raw_path)
      index_path = File.join(@static_dir, "index.html")
      unless File.file?(index_path)
        html = <<~HTML
          <!doctype html>
          <html lang="tr">
          <head><meta charset="utf-8"><title>Ulak Arayüz Derlenmedi</title></head>
          <body style="font-family: system-ui, sans-serif; background: #F5F2EB; color: #171614; padding: 3rem;">
            <h1>Ulak GUI henüz derlenmedi</h1>
            <p>Arayüzü derlemek için şu komutu çalıştırın:</p>
            <pre style="background:#ECE7DD;padding:1rem;border-radius:6px;">cd gui && pnpm install && pnpm build</pre>
          </body>
          </html>
        HTML
        return send_response(sock, 503, "text/html; charset=utf-8", html)
      end

      clean = raw_path == "/" ? "index.html" : raw_path.sub(%r{\A/+}, "")
      target = File.expand_path(File.join(@static_dir, clean))
      unless target.start_with?("#{@static_dir}/") && File.file?(target)
        # SPA fallback only for extensionless routes; reject traversal/missing assets
        if File.extname(clean).empty? && !clean.include?("..")
          target = index_path
        else
          return send_json(sock, 404, { "error" => "Dosya bulunamadı" })
        end
      end

      ext = File.extname(target).downcase
      content_type = MIME_TYPES[ext] || "application/octet-stream"
      send_response(sock, 200, content_type, File.binread(target))
    end

    def read_http_request(sock)
      header_buf = String.new(encoding: Encoding::BINARY)
      while (idx = header_buf.index("\r\n\r\n")).nil?
        chunk = sock.readpartial(4096)
        header_buf << chunk
        return nil if header_buf.bytesize > MAX_HEADER_BYTES
      end

      head = header_buf.byteslice(0, idx)
      rest = header_buf.byteslice(idx + 4, header_buf.bytesize - idx - 4)
      lines = head.split("\r\n")
      req_line = lines.shift
      return nil unless req_line

      parts = req_line.split(" ")
      return nil unless parts.size >= 2

      method = parts[0]
      full_path = parts[1]
      path = full_path.split("?", 2).first

      headers = {}
      lines.each do |line|
        sep = line.index(":")
        next unless sep

        k = line[0...sep].strip.downcase
        v = line[(sep + 1)..].strip
        headers[k] = v
      end

      content_length = headers["content-length"].to_i
      return nil if content_length < 0 || content_length > MAX_BODY_BYTES

      body = rest.dup
      while body.bytesize < content_length
        chunk = sock.read(content_length - body.bytesize)
        return nil if chunk.nil? || chunk.empty?

        body << chunk.b
      end
      body = body.byteslice(0, content_length)

      { method: method, path: path, headers: headers, body: body }
    rescue EOFError, IOError, SystemCallError
      nil
    end

    def allowed_origin?(origin)
      return true if origin.nil? || origin.empty?

      origin.match?(%r{\Ahttp://(127\.0\.0\.1|localhost)(:\d+)?\z})
    end

    def parse_json_body(raw)
      return {} if raw.nil? || raw.empty?

      obj = JSON.parse(raw.force_encoding(Encoding::UTF_8))
      raise JSON::ParserError, "JSON nesnesi bekleniyor" unless obj.is_a?(Hash)

      obj
    end

    def split_host_port(spec)
      idx = spec.rindex(":")
      return [nil, nil] unless idx

      host = spec[0...idx].delete_prefix("[").delete_suffix("]")
      port = spec[(idx + 1)..].to_i
      return [nil, nil] if host.empty? || port <= 0

      [host, port]
    end

    def send_json(sock, status, obj)
      send_response(sock, status, "application/json; charset=utf-8", JSON.generate(obj))
    end

    def send_response(sock, status, content_type, body)
      reason = case status
               when 200 then "OK"
               when 400 then "Bad Request"
               when 403 then "Forbidden"
               when 404 then "Not Found"
               when 502 then "Bad Gateway"
               when 503 then "Service Unavailable"
               else "Error"
               end
      bin = body.b
      header = [
        "HTTP/1.1 #{status} #{reason}",
        "Content-Type: #{content_type}",
        "Content-Length: #{bin.bytesize}",
        "Cache-Control: no-store",
        "Connection: close",
        "\r\n"
      ].join("\r\n")
      sock.write(header)
      sock.write(bin)
      sock.flush
    end

    def close_quietly(sock)
      sock&.close unless sock&.closed?
    rescue IOError
      nil
    end

    def track_thread(thread)
      @threads_mutex.synchronize do
        @threads.reject! { |t| !t.alive? }
        @threads << thread
      end
    end
  end
end
