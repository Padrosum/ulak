# frozen_string_literal: true

require "fileutils"
require "json"

module Ulak
  class Identity
    attr_reader :sign_key, :enc_key, :alias_name, :created_at, :node_id

    def initialize(sign_key:, enc_key:, alias_name:, created_at:)
      @sign_key = sign_key
      @enc_key = enc_key
      @alias_name = alias_name.to_s
      @created_at = created_at.to_i
      @node_id = Crypto.node_id_from_pub(@sign_key.raw_public_key)
    end

    def self.generate(alias_name:)
      new(
        sign_key: Crypto.generate_ed25519,
        enc_key: Crypto.generate_x25519,
        alias_name: alias_name,
        created_at: Time.now.to_i
      )
    end

    def self.load_or_create(path, alias_name:)
      if File.exist?(path)
        data = JSON.parse(File.read(path))
        sign_key = Crypto.load_ed25519_private(Crypto.b64_decode(data.fetch("sign_priv")))
        enc_key = Crypto.load_x25519_private(Crypto.b64_decode(data.fetch("enc_priv")))
        return new(
          sign_key: sign_key,
          enc_key: enc_key,
          alias_name: alias_name || data["alias"] || "dugum",
          created_at: data.fetch("created_at")
        )
      end

      id = generate(alias_name: alias_name)
      id.save(path)
      id
    end

    def save(path)
      dir = File.dirname(path)
      FileUtils.mkdir_p(dir)
      File.chmod(0o700, dir)
      payload = {
        "proto" => PROTO_VERSION,
        "node_id" => @node_id,
        "alias" => @alias_name,
        "created_at" => @created_at,
        "sign_priv" => Crypto.b64_encode(@sign_key.raw_private_key),
        "enc_priv" => Crypto.b64_encode(@enc_key.raw_private_key)
      }
      File.write(path, JSON.pretty_generate(payload))
      File.chmod(0o600, path)
    end

    def fingerprint
      Crypto.fingerprint(@node_id)
    end

    def sign_pub_bytes
      @sign_key.raw_public_key
    end

    def enc_pub_bytes
      @enc_key.raw_public_key
    end

    def card
      sig_input = self.class.card_sig_input(
        @node_id, @alias_name, sign_pub_bytes, enc_pub_bytes, @created_at
      )
      {
        "type" => "card",
        "proto" => PROTO_VERSION,
        "node_id" => @node_id,
        "alias" => @alias_name,
        "sign_pub" => Crypto.b64_encode(sign_pub_bytes),
        "enc_pub" => Crypto.b64_encode(enc_pub_bytes),
        "created_at" => @created_at,
        "sig" => Crypto.b64_encode(Crypto.ed25519_sign(@sign_key, sig_input))
      }
    end

    def self.card_sig_input(node_id, alias_name, sign_pub, enc_pub, created_at)
      Crypto.pack_fields([
        "#{PROTO_VERSION}:card",
        node_id,
        alias_name,
        sign_pub,
        enc_pub,
        created_at.to_i.to_s
      ])
    end

    def self.verify_card(card)
      raise AuthError, "kimlik kartı Hash olmalı" unless card.is_a?(Hash)
      raise AuthError, "geçersiz kart tipi" unless card["type"] == "card"
      raise AuthError, "desteklenmeyen protokol sürümü" unless card["proto"] == PROTO_VERSION

      node_id = card["node_id"]
      alias_name = card["alias"]
      created_at = card["created_at"]
      raise AuthError, "eksik kart alanı" unless node_id.is_a?(String) && alias_name.is_a?(String) && created_at.is_a?(Integer)

      sign_pub = Crypto.b64_decode(card["sign_pub"])
      enc_pub = Crypto.b64_decode(card["enc_pub"])
      sig = Crypto.b64_decode(card["sig"])

      raise AuthError, "geçersiz sign_pub uzunluğu" unless sign_pub.bytesize == 32
      raise AuthError, "geçersiz enc_pub uzunluğu" unless enc_pub.bytesize == 32
      raise AuthError, "node_id açık anahtarla uyuşmuyor" unless Crypto.node_id_from_pub(sign_pub) == node_id

      msg = card_sig_input(node_id, alias_name, sign_pub, enc_pub, created_at)
      raise AuthError, "kimlik kartı imzası geçersiz" unless Crypto.ed25519_verify(sign_pub, sig, msg)

      card
    rescue CryptoError => e
      raise AuthError, "kimlik kartı doğrulama hatası: #{e.message}"
    end
  end
end
