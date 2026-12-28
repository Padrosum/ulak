# frozen_string_literal: true

require "fileutils"
require "socket"

module Ulak
  class Node
    attr_reader :identity, :store, :host, :port
    attr_accessor :on_message, :on_ack, :on_peer, :on_event

    def initialize(
      identity:,
      host: "127.0.0.1",
      port: 0,
      data_dir: nil,
      lan_discovery: false,
      discovery_port: DEFAULT_DISCOVERY_PORT,
      auto_connect_pex: false,
      rekey_interval: DEFAULT_REKEY_INTERVAL,
      on_message: nil,
      on_ack: nil,
      on_peer: nil,
      on_event: nil
    )
      @identity = identity
      @host = host
      @requested_port = port.to_i
      @port = @requested_port
      @lan_discovery = lan_discovery
      @discovery_port = discovery_port
      @auto_connect_pex = auto_connect_pex
      @rekey_interval = rekey_interval
      @on_message = on_message
      @on_ack = on_ack
      @on_peer = on_peer
      @on_event = on_event

      store_path = data_dir ? File.join(data_dir, "peers.json") : nil
      @store = Store.new(path: store_path)
      @store.upsert_card(@identity.card)

      @peers = {}        # node_id => Transport
      @connecting = {}   # "host:port" => true
      @peers_mutex = Mutex.new
      @threads = []
      @threads_mutex = Mutex.new
      @server = nil
      @discovery = nil
      @running = false
    end

    def start
      return self if @running

      @server = TCPServer.new(@host, @requested_port)
      @port = @server.addr[1]
      @running = true
      emit("Dinleniyor: #{@host}:#{@port} (#{Crypto.fingerprint(@identity.node_id)})")

      accept_thread = Thread.new { accept_loop }
      track_thread(accept_thread)

      if @lan_discovery
        @discovery = Discovery.new(
          node_id: @identity.node_id,
          tcp_port: @port,
          discovery_port: @discovery_port,
          on_discovered: ->(ip, peer_port, peer_id) { handle_discovered(ip, peer_port, peer_id) },
          on_event: ->(msg) { emit(msg) }
        )
        @discovery.start
      end

      self
    end

    def stop
      return unless @running

      @running = false
      @discovery&.stop
      @server&.close unless @server&.closed?

      transports = @peers_mutex.synchronize do
        list = @peers.values
        @peers.clear
        list
      end
      transports.each(&:close)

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

    def connect(host, port)
      target_port = port.to_i
      raise ArgumentError, "geçersiz port" if target_port <= 0

      # shortcut: NAT traversal (STUN/TURN/hole-punching) yok; internet üstü doğrudan bağlantı için port yönlendirme veya tünel gerekir.
      sock = TCPSocket.new(host, target_port)
      transport = Transport.handshake_initiator(
        io: sock,
        identity: @identity,
        listen_port: @port,
        rekey_interval: @rekey_interval
      )
      register_peer(transport, host, target_port)
      t = Thread.new { peer_loop(transport) }
      track_thread(t)
      transport.peer_card
    rescue Error, SystemCallError, IOError
      sock&.close if sock && !sock.closed?
      raise
    end

    def connected_peers
      @peers_mutex.synchronize { @peers.keys.dup }
    end

    def send_message(recipient_query, body, ttl: DEFAULT_TTL)
      card = @store.find_peer(recipient_query)
      raise TrustError, "alıcı bulunamadı veya belirsiz: #{recipient_query}" unless card
      raise ArgumentError, "kendine mesaj gönderilemez" if card["node_id"] == @identity.node_id

      envelope = Envelope.seal(
        sender_identity: @identity,
        recipient_card: card,
        body: body,
        ttl: ttl
      )
      msg_id = envelope["msg_id"]
      @store.mark_seen(msg_id)
      @store.buffer_envelope(envelope)

      direct = @peers_mutex.synchronize { @peers[card["node_id"]] }
      if direct
        safe_send(direct, envelope)
      else
        broadcast(envelope)
      end

      msg_id
    end

    private

    def accept_loop
      while @running
        begin
          sock = @server.accept
        rescue IOError, Errno::EBADF
          break unless @running
          next
        end

        t = Thread.new do
          remote_ip = sock.peeraddr[3] rescue nil
          begin
            transport = Transport.handshake_responder(
              io: sock,
              identity: @identity,
              listen_port: @port,
              rekey_interval: @rekey_interval
            )
            register_peer(transport, remote_ip, transport.peer_listen_port)
            peer_loop(transport)
          rescue Error, IOError, SystemCallError => e
            sock.close unless sock.closed?
            emit("Gelen bağlantı reddedildi: #{e.message}") if @running
          end
        end
        track_thread(t)
      end
    end

    def register_peer(transport, remote_ip, remote_port)
      peer_card = transport.peer_card
      peer_id = peer_card["node_id"]
      is_new_card = @store.upsert_card(peer_card)
      @store.add_addr(peer_id, remote_ip, remote_port) if remote_ip && remote_port.to_i > 0

      old_transport = @peers_mutex.synchronize do
        prev = @peers[peer_id]
        @peers[peer_id] = transport
        prev
      end
      old_transport&.close if old_transport && old_transport != transport

      emit("Bağlandı: #{peer_card["alias"]} (#{Crypto.fingerprint(peer_id)})")
      @on_peer&.call(peer_card)

      sync_with_peer(transport)
      broadcast({ "type" => "cards", "cards" => [peer_card] }, exclude_id: peer_id) if is_new_card
    end

    def sync_with_peer(transport)
      peer_id = transport.peer_node_id
      safe_send(transport, { "type" => "cards", "cards" => @store.all_cards })
      addrs = @store.known_addrs(exclude_id: peer_id)
      safe_send(transport, { "type" => "pex", "peers" => addrs }) unless addrs.empty?
      flush_buffered_to(transport)
    end

    def flush_buffered_to(transport)
      @store.buffered_envelopes_for(transport.peer_node_id).each do |env|
        safe_send(transport, env)
      end
      @store.all_buffered.each do |env|
        next if env["recipient_id"] == transport.peer_node_id
        next if env["sender_id"] == transport.peer_node_id

        safe_send(transport, env)
      end
    end

    def peer_loop(transport)
      peer_id = transport.peer_node_id
      while @running && !transport.closed?
        msg = transport.recv_message
        break if msg.nil?

        handle_message(transport, msg)
      end
    rescue Error, IOError, SystemCallError => e
      emit("Bağlantı sonlandı (#{Crypto.fingerprint(peer_id)}): #{e.message}") if @running
    ensure
      transport.close
      @peers_mutex.synchronize do
        @peers.delete(peer_id) if @peers[peer_id] == transport
      end
    end

    def handle_message(transport, msg)
      case msg["type"]
      when "cards"
        handle_cards(transport.peer_node_id, msg)
      when "pex"
        handle_pex(msg)
      when "e2e_msg"
        handle_e2e_msg(transport.peer_node_id, msg)
      when "e2e_ack"
        handle_e2e_ack(transport.peer_node_id, msg)
      else
        emit("Bilinmeyen mesaj tipi: #{msg["type"]}")
      end
    end

    def handle_cards(from_id, msg)
      cards = Array(msg["cards"])
      updated = []
      cards.each do |card|
        begin
          if @store.upsert_card(card)
            updated << card
            @on_peer&.call(card)
          end
        rescue AuthError, TrustError => e
          emit("Kart reddedildi: #{e.message}")
        end
      end
      return if updated.empty?

      broadcast({ "type" => "cards", "cards" => updated }, exclude_id: from_id)
    end

    def handle_pex(msg)
      entries = Array(msg["peers"])
      entries.each do |entry|
        next unless entry.is_a?(Hash)

        node_id = entry["node_id"]
        addr = entry["addr"].to_s
        next if node_id.nil? || node_id == @identity.node_id

        host, port_str = split_addr(addr)
        port = port_str.to_i
        next if host.nil? || port <= 0

        @store.add_addr(node_id, host, port)
        maybe_connect_async(host, port, node_id) if @auto_connect_pex
      end
    end

    def handle_e2e_msg(from_id, envelope)
      msg_id = envelope["msg_id"]
      return unless msg_id.is_a?(String)
      return unless @store.mark_seen(msg_id)

      if envelope["recipient_id"] == @identity.node_id
        sender_card = @store.get_card(envelope["sender_id"])
        unless sender_card
          emit("Gönderen kartı bilinmiyor: #{envelope["sender_id"]}")
          return
        end

        begin
          opened = Envelope.open(envelope, recipient_identity: @identity, sender_card: sender_card)
          @store.drop_buffered(msg_id)
          @on_message&.call(opened)
          ack = Envelope.seal_ack(
            sender_identity: @identity,
            recipient_id: envelope["sender_id"],
            msg_id: msg_id
          )
          @store.mark_seen("ack:#{msg_id}")
          send_ack(ack, envelope["sender_id"], fallback_peer_id: from_id)
        rescue AuthError => e
          emit("Şifreli mesaj reddedildi: #{e.message}")
        end
      else
        @store.buffer_envelope(envelope)
        ttl = envelope["ttl"].to_i
        if ttl > 1
          fwd = envelope.merge("ttl" => ttl - 1)
          broadcast(fwd, exclude_id: from_id)
        end
      end
    end

    def handle_e2e_ack(from_id, ack)
      msg_id = ack["msg_id"]
      return unless msg_id.is_a?(String)
      return unless @store.mark_seen("ack:#{msg_id}")

      @store.drop_buffered(msg_id)
      if ack["recipient_id"] == @identity.node_id
        sender_card = @store.get_card(ack["sender_id"])
        unless sender_card
          emit("ACK gönderen kartı bilinmiyor: #{ack["sender_id"]}")
          return
        end

        begin
          Envelope.verify_ack(ack, sender_card: sender_card)
          @on_ack&.call(msg_id, sender_card)
        rescue AuthError => e
          emit("ACK reddedildi: #{e.message}")
        end
      else
        ttl = ack["ttl"].to_i
        if ttl > 1
          fwd = ack.merge("ttl" => ttl - 1)
          broadcast(fwd, exclude_id: from_id)
        end
      end
    end

    def send_ack(ack, target_id, fallback_peer_id:)
      direct = @peers_mutex.synchronize { @peers[target_id] }
      if direct
        safe_send(direct, ack)
      else
        broadcast(ack)
      end
    end

    def handle_discovered(ip, port, peer_id)
      return if peer_id == @identity.node_id

      maybe_connect_async(ip, port, peer_id)
    end

    def maybe_connect_async(host, port, node_id)
      return unless @running
      return if node_id && connected_peers.include?(node_id)

      key = "#{host}:#{port}"
      should_try = @peers_mutex.synchronize do
        next false if @connecting[key]

        @connecting[key] = true
        true
      end
      return unless should_try

      t = Thread.new do
        begin
          connect(host, port)
        rescue StandardError
          nil
        ensure
          @peers_mutex.synchronize { @connecting.delete(key) }
        end
      end
      track_thread(t)
    end

    def broadcast(msg, exclude_id: nil)
      targets = @peers_mutex.synchronize do
        @peers.each_with_object([]) do |(id, transport), acc|
          acc << transport unless exclude_id && id == exclude_id
        end
      end
      targets.each { |transport| safe_send(transport, msg) }
    end

    def safe_send(transport, msg)
      transport.send_message(msg)
    rescue IOError, SystemCallError, Error
      transport.close
    end

    def split_addr(addr)
      idx = addr.rindex(":")
      return [nil, nil] unless idx

      host = addr[0...idx].delete_prefix("[").delete_suffix("]")
      [host, addr[(idx + 1)..]]
    end

    def track_thread(thread)
      @threads_mutex.synchronize do
        @threads.reject! { |t| !t.alive? }
        @threads << thread
      end
    end

    def emit(message)
      @on_event&.call(message)
    end
  end
end
