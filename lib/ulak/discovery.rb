# frozen_string_literal: true

require "json"
require "socket"

module Ulak
  class Discovery
    ANNOUNCE_INTERVAL = 3.0

    def initialize(node_id:, tcp_port:, discovery_port: DEFAULT_DISCOVERY_PORT, on_discovered:, on_event: nil)
      @node_id = node_id
      @tcp_port = tcp_port
      @discovery_port = discovery_port
      @on_discovered = on_discovered
      @on_event = on_event
      @running = false
      @threads = []
      @recv_sock = nil
      @send_sock = nil
    end

    def start
      return if @running

      @running = true
      begin
        @recv_sock = UDPSocket.new
        @recv_sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_REUSEADDR, 1)
        if Socket.const_defined?(:SO_REUSEPORT)
          begin
            @recv_sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_REUSEPORT, 1)
          rescue SystemCallError
            nil
          end
        end
        @recv_sock.bind("0.0.0.0", @discovery_port)

        @send_sock = UDPSocket.new
        @send_sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_BROADCAST, 1)
      rescue SystemCallError => e
        emit("LAN keşfi başlatılamadı: #{e.message}")
        stop
        return
      end

      @threads << Thread.new { listen_loop }
      @threads << Thread.new { announce_loop }
    end

    def stop
      @running = false
      [@recv_sock, @send_sock].each do |sock|
        sock&.close unless sock&.closed?
      rescue IOError
        nil
      end
      @threads.each do |t|
        t.join(1.0)
        t.kill if t.alive?
      end
      @threads.clear
    end

    private

    def listen_loop
      while @running
        begin
          data, addr = @recv_sock.recvfrom(1024)
          next unless data

          msg = JSON.parse(data)
          next unless msg.is_a?(Hash) && msg["proto"] == PROTO_VERSION && msg["type"] == "lan_beacon"

          peer_id = msg["node_id"]
          peer_port = msg["port"].to_i
          next if peer_id.nil? || peer_id == @node_id || peer_port <= 0

          ip = addr[3]
          @on_discovered.call(ip, peer_port, peer_id)
        rescue JSON::ParserError
          next
        rescue IOError, Errno::EBADF, Errno::ECONNRESET
          break unless @running
        rescue StandardError => e
          emit("LAN dinleme uyarısı: #{e.message}") if @running
        end
      end
    end

    def announce_loop
      payload = JSON.generate({
        "proto" => PROTO_VERSION,
        "type" => "lan_beacon",
        "node_id" => @node_id,
        "port" => @tcp_port
      })
      while @running
        begin
          @send_sock.send(payload, 0, "255.255.255.255", @discovery_port)
        rescue IOError, SystemCallError => e
          emit("LAN yayın uyarısı: #{e.message}") if @running
        end
        ANNOUNCE_INTERVAL.to_i.times do
          break unless @running

          sleep 1.0
        end
      end
    end

    def emit(message)
      @on_event&.call(message)
    end
  end
end
