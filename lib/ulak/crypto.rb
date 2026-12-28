# frozen_string_literal: true

require "digest"
require "openssl"
require "securerandom"

module Ulak
  module Crypto
    B64_REGEX = /\A[A-Za-z0-9+\/]*={0,2}\z/

    module_function

    def pack_fields(fields)
      buf = String.new(encoding: Encoding::BINARY)
      fields.each do |field|
        bytes = field.to_s.b
        buf << [bytes.bytesize].pack("N")
        buf << bytes
      end
      buf
    end

    def sha256(data)
      Digest::SHA256.digest(data.b)
    end

    def random_bytes(count)
      SecureRandom.random_bytes(count)
    end

    def b64_encode(bin)
      [bin.b].pack("m0")
    end

    def b64_decode(str)
      raise CryptoError, "base64 değeri metin değil" unless str.is_a?(String)
      if (str.bytesize % 4) != 0 || !B64_REGEX.match?(str)
        raise CryptoError, "geçersiz base64 biçimi"
      end

      decoded = str.unpack1("m0")
      if [decoded].pack("m0") != str
        raise CryptoError, "geçersiz base64 dolgusu"
      end

      decoded
    end

    def node_id_from_pub(ed_pub_bytes)
      bytes = ed_pub_bytes.b
      raise CryptoError, "Ed25519 açık anahtarı 32 bayt olmalı" unless bytes.bytesize == 32

      Digest::SHA256.hexdigest(bytes)
    end

    def fingerprint(node_id)
      node_id.to_s[0, 16].upcase.scan(/.{1,4}/).join("-")
    end

    def generate_ed25519
      OpenSSL::PKey.generate_key("ED25519")
    end

    def generate_x25519
      OpenSSL::PKey.generate_key("X25519")
    end

    def load_ed25519_private(raw_bytes)
      bytes = raw_bytes.b
      raise CryptoError, "Ed25519 özel anahtarı 32 bayt olmalı" unless bytes.bytesize == 32

      OpenSSL::PKey.new_raw_private_key("ED25519", bytes)
    rescue OpenSSL::PKey::PKeyError => e
      raise CryptoError, "Ed25519 anahtarı yüklenemedi: #{e.message}"
    end

    def load_x25519_private(raw_bytes)
      bytes = raw_bytes.b
      raise CryptoError, "X25519 özel anahtarı 32 bayt olmalı" unless bytes.bytesize == 32

      OpenSSL::PKey.new_raw_private_key("X25519", bytes)
    rescue OpenSSL::PKey::PKeyError => e
      raise CryptoError, "X25519 anahtarı yüklenemedi: #{e.message}"
    end

    def ed25519_sign(priv_key, message)
      priv_key.sign(nil, message.b)
    rescue OpenSSL::PKey::PKeyError => e
      raise CryptoError, "imzalama hatası: #{e.message}"
    end

    def ed25519_verify(pub_bytes, sig_bytes, message)
      pub = pub_bytes.b
      sig = sig_bytes.b
      return false unless pub.bytesize == 32 && sig.bytesize == 64

      key = OpenSSL::PKey.new_raw_public_key("ED25519", pub)
      key.verify(nil, sig, message.b)
    rescue OpenSSL::PKey::PKeyError
      false
    end

    def x25519_shared(priv_key, peer_pub_bytes)
      peer = peer_pub_bytes.b
      raise CryptoError, "X25519 açık anahtarı 32 bayt olmalı" unless peer.bytesize == 32

      peer_key = OpenSSL::PKey.new_raw_public_key("X25519", peer)
      shared = priv_key.derive(peer_key).b
      if shared.bytesize != 32 || shared == ("\x00".b * 32)
        raise CryptoError, "geçersiz X25519 ortak sırrı"
      end

      shared
    rescue OpenSSL::PKey::PKeyError => e
      raise CryptoError, "X25519 türetme hatası: #{e.message}"
    end

    def hkdf(ikm, salt:, info:, length: 32)
      OpenSSL::KDF.hkdf(ikm.b, salt: salt.b, info: info.b, length: length, hash: "SHA256")
    rescue OpenSSL::KDF::KDFError => e
      raise CryptoError, "HKDF hatası: #{e.message}"
    end

    def aead_encrypt(key:, nonce:, plaintext:, aad: "")
      k = key.b
      n = nonce.b
      pt = plaintext.b
      raise CryptoError, "AEAD anahtarı 32 bayt olmalı" unless k.bytesize == 32
      raise CryptoError, "AEAD nonce 12 bayt olmalı" unless n.bytesize == 12

      cipher = OpenSSL::Cipher.new("chacha20-poly1305")
      cipher.encrypt
      cipher.key = k
      cipher.iv = n
      cipher.auth_data = aad.b
      # Ruby OpenSSL empty update("") raises ArgumentError/CipherError
      ct = pt.empty? ? cipher.final : cipher.update(pt) + cipher.final
      [ct, cipher.auth_tag(16)]
    rescue OpenSSL::Cipher::CipherError => e
      raise CryptoError, "şifreleme hatası: #{e.message}"
    end

    def aead_decrypt(key:, nonce:, ciphertext:, tag:, aad: "")
      k = key.b
      n = nonce.b
      ct = ciphertext.b
      t = tag.b
      raise CryptoError, "AEAD anahtarı 32 bayt olmalı" unless k.bytesize == 32
      raise CryptoError, "AEAD nonce 12 bayt olmalı" unless n.bytesize == 12
      raise AuthError, "AEAD etiketi 16 bayt olmalı" unless t.bytesize == 16

      cipher = OpenSSL::Cipher.new("chacha20-poly1305")
      cipher.decrypt
      cipher.key = k
      cipher.iv = n
      cipher.auth_tag = t
      cipher.auth_data = aad.b
      ct.empty? ? cipher.final : cipher.update(ct) + cipher.final
    rescue OpenSSL::Cipher::CipherError
      raise AuthError, "şifre çözme / kimlik doğrulama başarısız"
    end
  end
end
