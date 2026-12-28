# frozen_string_literal: true

require "json"

module Ulak
  class Transport
    DIR_I2R = 1
    DIR_R2I = 2

    attr_reader :peer_card, :peer_node_id, :peer_listen_port

    def initialize(io:, peer_card:, peer_listen_port:, tx_key:, rx_key:, tx_dir:, rx_dir:, rekey_interval: DEFAULT_REKEY_INTERVAL)
      @io = io
      @peer_card = peer_card
      @peer_node_id = peer_card["node_id"]
      @peer_listen_port = peer_listen_port.to_i
      @tx_key = tx_key.b
      @rx_key = rx_key.b
      @tx_dir = tx_dir
      @rx_dir = rx_dir
      @rekey_interval = rekey_interval
      @tx_counter = 0
      @rx_counter = 0
      @tx_mutex = Mutex.new
      @rx_mutex = Mutex.new
      @closed = false
    end

    def self.handshake_initiator(io:, identity:, listen_port: 0, rekey_interval: DEFAULT_REKEY_INTERVAL)
      my_eph = Crypto.generate_x25519
      my_nonce = Crypto.random_bytes(32)
      my_card = identity.card
      sig_in = Crypto.pack_fields([
        "#{PROTO_VERSION}:hello",
        identity.node_id,
        my_eph.raw_public_key,
        my_nonce,
        listen_port.to_i.to_s
      ])
      hello = {
        "proto" => PROTO_VERSION,
        "card" => my_card,
        "eph_pub" => Crypto.b64_encode(my_eph.raw_public_key),
        "nonce" => Crypto.b64_encode(my_nonce),
        "listen_port" => listen_port.to_i,
        "sig" => Crypto.b64_encode(Crypto.ed25519_sign(identity.sign_key, sig_in))
      }
      hello_bytes = JSON.generate(hello).b
      Frame.write(io, hello_bytes)
      h1 = Crypto.sha256(hello_bytes)

      ack_bytes = Frame.read(io)
      raise HandshakeError, "HELLO_ACK alınamadı" unless ack_bytes

      ack = parse_json_object(ack_bytes, "HELLO_ACK")
      raise HandshakeError, "HELLO_ACK protokol uyuşmazlığı" unless ack["proto"] == PROTO_VERSION

      peer_card = Identity.verify_card(ack["card"])
      raise HandshakeError, "kendine bağlantı reddedildi" if peer_card["node_id"] == identity.node_id

      peer_eph = Crypto.b64_decode(ack["eph_pub"])
      peer_nonce = Crypto.b64_decode(ack["nonce"])
      peer_port = ack["listen_port"].to_i
      peer_sig = Crypto.b64_decode(ack["sig"])
      peer_sign_pub = Crypto.b64_decode(peer_card["sign_pub"])
      raise HandshakeError, "geçersiz responder nonce" unless peer_nonce.bytesize == 32

      ack_sig_in = Crypto.pack_fields([
        "#{PROTO_VERSION}:hello_ack",
        h1,
        peer_card["node_id"],
        peer_eph,
        peer_nonce,
        peer_port.to_s
      ])
      unless Crypto.ed25519_verify(peer_sign_pub, peer_sig, ack_sig_in)
        raise AuthError, "HELLO_ACK imzası geçersiz"
      end

      h2 = Crypto.sha256(hello_bytes + ack_bytes)
      finish_sig = Crypto.ed25519_sign(identity.sign_key, Crypto.pack_fields(["#{PROTO_VERSION}:finish", h2]))
      Frame.write(io, JSON.generate({ "sig" => Crypto.b64_encode(finish_sig) }).b)

      shared = Crypto.x25519_shared(my_eph, peer_eph)
      k_i2r = Crypto.hkdf(shared, salt: h2, info: "#{PROTO_VERSION}:init->resp")
      k_r2i = Crypto.hkdf(shared, salt: h2, info: "#{PROTO_VERSION}:resp->init")

      new(
        io: io,
        peer_card: peer_card,
        peer_listen_port: peer_port,
        tx_key: k_i2r,
        rx_key: k_r2i,
        tx_dir: DIR_I2R,
        rx_dir: DIR_R2I,
        rekey_interval: rekey_interval
      )
    rescue CryptoError => e
      raise HandshakeError, "el sıkışma kripto hatası: #{e.message}"
    end

    def self.handshake_responder(io:, identity:, listen_port: 0, rekey_interval: DEFAULT_REKEY_INTERVAL)
      hello_bytes = Frame.read(io)
      raise HandshakeError, "HELLO alınamadı" unless hello_bytes

      hello = parse_json_object(hello_bytes, "HELLO")
      raise HandshakeError, "HELLO protokol uyuşmazlığı" unless hello["proto"] == PROTO_VERSION

      peer_card = Identity.verify_card(hello["card"])
      raise HandshakeError, "kendine bağlantı reddedildi" if peer_card["node_id"] == identity.node_id

      peer_eph = Crypto.b64_decode(hello["eph_pub"])
      peer_nonce = Crypto.b64_decode(hello["nonce"])
      peer_port = hello["listen_port"].to_i
      peer_sig = Crypto.b64_decode(hello["sig"])
      peer_sign_pub = Crypto.b64_decode(peer_card["sign_pub"])
      raise HandshakeError, "geçersiz initiator nonce" unless peer_nonce.bytesize == 32

      hello_sig_in = Crypto.pack_fields([
        "#{PROTO_VERSION}:hello",
        peer_card["node_id"],
        peer_eph,
        peer_nonce,
        peer_port.to_s
      ])
      unless Crypto.ed25519_verify(peer_sign_pub, peer_sig, hello_sig_in)
        raise AuthError, "HELLO imzası geçersiz"
      end

      h1 = Crypto.sha256(hello_bytes)
      my_eph = Crypto.generate_x25519
      my_nonce = Crypto.random_bytes(32)
      ack_sig_in = Crypto.pack_fields([
        "#{PROTO_VERSION}:hello_ack",
        h1,
        identity.node_id,
        my_eph.raw_public_key,
        my_nonce,
        listen_port.to_i.to_s
      ])
      ack = {
        "proto" => PROTO_VERSION,
        "card" => identity.card,
        "eph_pub" => Crypto.b64_encode(my_eph.raw_public_key),
        "nonce" => Crypto.b64_encode(my_nonce),
        "listen_port" => listen_port.to_i,
        "sig" => Crypto.b64_encode(Crypto.ed25519_sign(identity.sign_key, ack_sig_in))
      }
      ack_bytes = JSON.generate(ack).b
      Frame.write(io, ack_bytes)

      h2 = Crypto.sha256(hello_bytes + ack_bytes)
      finish_bytes = Frame.read(io)
      raise HandshakeError, "FINISH alınamadı" unless finish_bytes

      finish = parse_json_object(finish_bytes, "FINISH")
      finish_sig = Crypto.b64_decode(finish["sig"])
      unless Crypto.ed25519_verify(peer_sign_pub, finish_sig, Crypto.pack_fields(["#{PROTO_VERSION}:finish", h2]))
        raise AuthError, "FINISH imzası geçersiz"
      end

      shared = Crypto.x25519_shared(my_eph, peer_eph)
      k_i2r = Crypto.hkdf(shared, salt: h2, info: "#{PROTO_VERSION}:init->resp")
      k_r2i = Crypto.hkdf(shared, salt: h2, info: "#{PROTO_VERSION}:resp->init")

      new(
        io: io,
        peer_card: peer_card,
        peer_listen_port: peer_port,
        tx_key: k_r2i,
        rx_key: k_i2r,
        tx_dir: DIR_R2I,
        rx_dir: DIR_I2R,
        rekey_interval: rekey_interval
      )
    rescue CryptoError => e
      raise HandshakeError, "el sıkışma kripto hatası: #{e.message}"
    end

    def send_message(obj)
      plaintext = JSON.generate(obj).b
      @tx_mutex.synchronize do
        raise IOError, "bağlantı kapalı" if @closed

        counter = @tx_counter
        nonce = build_nonce(counter)
        aad = build_aad(@tx_dir, counter)
        ct, tag = Crypto.aead_encrypt(key: @tx_key, nonce: nonce, plaintext: plaintext, aad: aad)
        frame = [counter].pack("Q>") + tag + ct
        Frame.write(@io, frame)
        @tx_counter += 1
        if @tx_counter >= @rekey_interval
          @tx_key = Crypto.hkdf(@tx_key, salt: "", info: "#{PROTO_VERSION}:rekey")
          @tx_counter = 0
        end
      end
    end

    def recv_message
      @rx_mutex.synchronize do
        raw = Frame.read(@io)
        return nil if raw.nil?
        raise ProtocolError, "şifreli çerçeve çok kısa" if raw.bytesize < 24

        counter = raw.byteslice(0, 8).unpack1("Q>")
        if counter != @rx_counter
          raise ProtocolError, "beklenmeyen çerçeve sayacı (tekrar/sıra bozulma)"
        end

        tag = raw.byteslice(8, 16)
        ct = raw.byteslice(24, raw.bytesize - 24)
        nonce = build_nonce(counter)
        aad = build_aad(@rx_dir, counter)
        pt = Crypto.aead_decrypt(key: @rx_key, nonce: nonce, ciphertext: ct, tag: tag, aad: aad)
        @rx_counter += 1
        if @rx_counter >= @rekey_interval
          @rx_key = Crypto.hkdf(@rx_key, salt: "", info: "#{PROTO_VERSION}:rekey")
          @rx_counter = 0
        end
        self.class.parse_json_object(pt, "MESAJ")
      end
    end

    def close
      @closed = true
      @io.close unless @io.closed?
    rescue IOError
      nil
    end

    def closed?
      @closed || @io.closed?
    end

    def self.parse_json_object(bytes, label)
      obj = JSON.parse(bytes.force_encoding(Encoding::UTF_8))
      raise ProtocolError, "#{label} JSON nesnesi olmalı" unless obj.is_a?(Hash)

      obj
    rescue JSON::ParserError, EncodingError => e
      raise ProtocolError, "#{label} geçersiz JSON: #{e.message}"
    end

    private

    def build_nonce(counter)
      "\x00\x00\x00\x00".b + [counter].pack("Q>")
    end

    def build_aad(dir_byte, counter)
      "#{PROTO_VERSION}:frame".b + [dir_byte].pack("C") + [counter].pack("Q>")
    end
  end
end
