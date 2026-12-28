# frozen_string_literal: true

require "json"
require "securerandom"

module Ulak
  module Envelope
    module_function

    def seal(sender_identity:, recipient_card:, body:, ttl: DEFAULT_TTL, msg_id: nil, sent_at: nil)
      Identity.verify_card(recipient_card)
      msg_id ||= SecureRandom.hex(16)
      sent_at ||= Time.now.to_i
      sender_id = sender_identity.node_id
      recipient_id = recipient_card["node_id"]
      recipient_enc_pub = Crypto.b64_decode(recipient_card["enc_pub"])

      eph = Crypto.generate_x25519
      dh = Crypto.x25519_shared(eph, recipient_enc_pub)
      salt = Crypto.sha256(Crypto.pack_fields(["#{PROTO_VERSION}:e2e-salt", msg_id, sender_id, recipient_id]))
      msg_key = Crypto.hkdf(dh, salt: salt, info: "#{PROTO_VERSION}:e2e")
      nonce = Crypto.random_bytes(12)
      aad = envelope_aad(msg_id, sender_id, recipient_id, sent_at, eph.raw_public_key)
      plaintext = JSON.generate({ "body" => body.to_s, "sent_at" => sent_at }).b
      ct, tag = Crypto.aead_encrypt(key: msg_key, nonce: nonce, plaintext: plaintext, aad: aad)
      sig_digest = envelope_sig_digest(aad, nonce, ct, tag)
      sig = Crypto.ed25519_sign(sender_identity.sign_key, sig_digest)

      {
        "type" => "e2e_msg",
        "proto" => PROTO_VERSION,
        "msg_id" => msg_id,
        "sender_id" => sender_id,
        "recipient_id" => recipient_id,
        "sent_at" => sent_at,
        "ttl" => ttl.to_i,
        "eph_pub" => Crypto.b64_encode(eph.raw_public_key),
        "nonce" => Crypto.b64_encode(nonce),
        "ciphertext" => Crypto.b64_encode(ct),
        "tag" => Crypto.b64_encode(tag),
        "sig" => Crypto.b64_encode(sig)
      }
    end

    def verify_signature(envelope, sender_card:)
      raise AuthError, "zarf Hash olmalı" unless envelope.is_a?(Hash)
      raise AuthError, "geçersiz zarf tipi" unless envelope["type"] == "e2e_msg"
      raise AuthError, "desteklenmeyen protokol sürümü" unless envelope["proto"] == PROTO_VERSION

      Identity.verify_card(sender_card)
      raise AuthError, "gönderen kimliği kartla uyuşmuyor" unless envelope["sender_id"] == sender_card["node_id"]

      msg_id = envelope["msg_id"]
      sender_id = envelope["sender_id"]
      recipient_id = envelope["recipient_id"]
      sent_at = envelope["sent_at"]
      unless msg_id.is_a?(String) && sender_id.is_a?(String) && recipient_id.is_a?(String) && sent_at.is_a?(Integer)
        raise AuthError, "eksik zarf alanı"
      end

      eph_pub = Crypto.b64_decode(envelope["eph_pub"])
      nonce = Crypto.b64_decode(envelope["nonce"])
      ct = Crypto.b64_decode(envelope["ciphertext"])
      tag = Crypto.b64_decode(envelope["tag"])
      sig = Crypto.b64_decode(envelope["sig"])
      sign_pub = Crypto.b64_decode(sender_card["sign_pub"])

      aad = envelope_aad(msg_id, sender_id, recipient_id, sent_at, eph_pub)
      sig_digest = envelope_sig_digest(aad, nonce, ct, tag)
      raise AuthError, "zarf imzası geçersiz" unless Crypto.ed25519_verify(sign_pub, sig, sig_digest)

      [aad, eph_pub, nonce, ct, tag]
    rescue CryptoError => e
      raise AuthError, "zarf doğrulama hatası: #{e.message}"
    end

    def open(envelope, recipient_identity:, sender_card:)
      aad, eph_pub, nonce, ct, tag = verify_signature(envelope, sender_card: sender_card)
      unless envelope["recipient_id"] == recipient_identity.node_id
        raise AuthError, "zarf bu düğüme ait değil"
      end

      dh = Crypto.x25519_shared(recipient_identity.enc_key, eph_pub)
      salt = Crypto.sha256(
        Crypto.pack_fields(["#{PROTO_VERSION}:e2e-salt", envelope["msg_id"], envelope["sender_id"], envelope["recipient_id"]])
      )
      msg_key = Crypto.hkdf(dh, salt: salt, info: "#{PROTO_VERSION}:e2e")
      pt = Crypto.aead_decrypt(key: msg_key, nonce: nonce, ciphertext: ct, tag: tag, aad: aad)
      utf8 = pt.force_encoding(Encoding::UTF_8)
      raise AuthError, "geçersiz UTF-8 içerik" unless utf8.valid_encoding?

      payload = JSON.parse(utf8)
      raise AuthError, "zarf içeriği Hash olmalı" unless payload.is_a?(Hash) && payload["body"].is_a?(String)

      {
        "msg_id" => envelope["msg_id"],
        "sender_id" => envelope["sender_id"],
        "sender_alias" => sender_card["alias"],
        "recipient_id" => envelope["recipient_id"],
        "sent_at" => envelope["sent_at"],
        "body" => payload["body"]
      }
    rescue CryptoError, JSON::ParserError => e
      raise AuthError, "zarf açılamadı: #{e.message}"
    end

    def seal_ack(sender_identity:, recipient_id:, msg_id:, ttl: DEFAULT_TTL, sent_at: nil)
      sent_at ||= Time.now.to_i
      sig_in = ack_sig_input(msg_id, sender_identity.node_id, recipient_id, sent_at)
      {
        "type" => "e2e_ack",
        "proto" => PROTO_VERSION,
        "msg_id" => msg_id,
        "sender_id" => sender_identity.node_id,
        "recipient_id" => recipient_id,
        "sent_at" => sent_at,
        "ttl" => ttl.to_i,
        "sig" => Crypto.b64_encode(Crypto.ed25519_sign(sender_identity.sign_key, sig_in))
      }
    end

    def verify_ack(ack, sender_card:)
      raise AuthError, "ACK Hash olmalı" unless ack.is_a?(Hash)
      raise AuthError, "geçersiz ACK tipi" unless ack["type"] == "e2e_ack"
      raise AuthError, "desteklenmeyen protokol sürümü" unless ack["proto"] == PROTO_VERSION

      Identity.verify_card(sender_card)
      raise AuthError, "ACK gönderen kimliği uyuşmuyor" unless ack["sender_id"] == sender_card["node_id"]

      msg_id = ack["msg_id"]
      sender_id = ack["sender_id"]
      recipient_id = ack["recipient_id"]
      sent_at = ack["sent_at"]
      unless msg_id.is_a?(String) && sender_id.is_a?(String) && recipient_id.is_a?(String) && sent_at.is_a?(Integer)
        raise AuthError, "eksik ACK alanı"
      end

      sign_pub = Crypto.b64_decode(sender_card["sign_pub"])
      sig = Crypto.b64_decode(ack["sig"])
      sig_in = ack_sig_input(msg_id, sender_id, recipient_id, sent_at)
      raise AuthError, "ACK imzası geçersiz" unless Crypto.ed25519_verify(sign_pub, sig, sig_in)

      true
    rescue CryptoError => e
      raise AuthError, "ACK doğrulama hatası: #{e.message}"
    end

    def envelope_aad(msg_id, sender_id, recipient_id, sent_at, eph_pub)
      Crypto.pack_fields([
        "#{PROTO_VERSION}:e2e",
        msg_id,
        sender_id,
        recipient_id,
        sent_at.to_i.to_s,
        eph_pub
      ])
    end

    def envelope_sig_digest(aad, nonce, ct, tag)
      Crypto.sha256(Crypto.pack_fields(["#{PROTO_VERSION}:e2e-sig", aad, nonce, ct, tag]))
    end

    def ack_sig_input(msg_id, sender_id, recipient_id, sent_at)
      Crypto.pack_fields(["#{PROTO_VERSION}:e2e-ack", msg_id, sender_id, recipient_id, sent_at.to_i.to_s])
    end
  end
end
