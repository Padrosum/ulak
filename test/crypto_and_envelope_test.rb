# frozen_string_literal: true

require_relative "test_helper"

class CryptoAndEnvelopeTest < Minitest::Test
  def test_aead_utf8_and_empty_plaintext
    key = Ulak::Crypto.random_bytes(32)
    nonce = Ulak::Crypto.random_bytes(12)
    aad = Ulak::Crypto.pack_fields(["ulak/1", "test"])

    ct, tag = Ulak::Crypto.aead_encrypt(key: key, nonce: nonce, plaintext: "merhaba dünya şğüöçıİ", aad: aad)
    pt = Ulak::Crypto.aead_decrypt(key: key, nonce: nonce, ciphertext: ct, tag: tag, aad: aad)
    assert_equal "merhaba dünya şğüöçıİ", pt.force_encoding(Encoding::UTF_8)

    ct_empty, tag_empty = Ulak::Crypto.aead_encrypt(key: key, nonce: nonce, plaintext: "", aad: aad)
    pt_empty = Ulak::Crypto.aead_decrypt(key: key, nonce: nonce, ciphertext: ct_empty, tag: tag_empty, aad: aad)
    assert_equal "", pt_empty
  end

  def test_aead_rejects_tampering
    key = Ulak::Crypto.random_bytes(32)
    nonce = Ulak::Crypto.random_bytes(12)
    ct, tag = Ulak::Crypto.aead_encrypt(key: key, nonce: nonce, plaintext: "gizli", aad: "aad1")

    bad_ct = ct.dup
    bad_ct.setbyte(0, bad_ct.getbyte(0) ^ 0xFF)
    assert_raises(Ulak::AuthError) do
      Ulak::Crypto.aead_decrypt(key: key, nonce: nonce, ciphertext: bad_ct, tag: tag, aad: "aad1")
    end

    bad_tag = tag.dup
    bad_tag.setbyte(0, bad_tag.getbyte(0) ^ 0x01)
    assert_raises(Ulak::AuthError) do
      Ulak::Crypto.aead_decrypt(key: key, nonce: nonce, ciphertext: ct, tag: bad_tag, aad: "aad1")
    end

    assert_raises(Ulak::AuthError) do
      Ulak::Crypto.aead_decrypt(key: key, nonce: nonce, ciphertext: ct, tag: tag, aad: "aad2")
    end
  end

  def test_identity_card_and_persistence
    Dir.mktmpdir do |dir|
      path = File.join(dir, "identity.json")
      id1 = Ulak::Identity.load_or_create(path, alias_name: "ali")
      id2 = Ulak::Identity.load_or_create(path, alias_name: "ali")
      assert_equal id1.node_id, id2.node_id
      assert_equal 0o600, File.stat(path).mode & 0o777

      card = id1.card
      assert Ulak::Identity.verify_card(card)

      forged = card.merge("alias" => "sahte")
      assert_raises(Ulak::AuthError) { Ulak::Identity.verify_card(forged) }
    end
  end

  def test_envelope_open_and_reject_wrong_recipient_or_forgery
    ali = Ulak::Identity.generate(alias_name: "ali")
    ayse = Ulak::Identity.generate(alias_name: "ayse")
    veli = Ulak::Identity.generate(alias_name: "veli")

    env = Ulak::Envelope.seal(sender_identity: ali, recipient_card: ayse.card, body: "Selam Ayşe!")
    opened = Ulak::Envelope.open(env, recipient_identity: ayse, sender_card: ali.card)
    assert_equal "Selam Ayşe!", opened["body"]
    assert_equal "ali", opened["sender_alias"]

    assert_raises(Ulak::AuthError) do
      Ulak::Envelope.open(env, recipient_identity: veli, sender_card: ali.card)
    end

    tampered = env.merge("ciphertext" => Ulak::Crypto.b64_encode("bozuk"))
    assert_raises(Ulak::AuthError) do
      Ulak::Envelope.open(tampered, recipient_identity: ayse, sender_card: ali.card)
    end

    assert_raises(Ulak::AuthError) do
      Ulak::Envelope.open(env, recipient_identity: ayse, sender_card: veli.card)
    end
  end

  def test_signed_ack_verification
    ali = Ulak::Identity.generate(alias_name: "ali")
    ayse = Ulak::Identity.generate(alias_name: "ayse")

    ack = Ulak::Envelope.seal_ack(sender_identity: ayse, recipient_id: ali.node_id, msg_id: "abc123")
    assert Ulak::Envelope.verify_ack(ack, sender_card: ayse.card)

    assert_raises(Ulak::AuthError) do
      Ulak::Envelope.verify_ack(ack.merge("msg_id" => "xyz999"), sender_card: ayse.card)
    end

    assert_raises(Ulak::AuthError) do
      Ulak::Envelope.verify_ack(ack, sender_card: ali.card)
    end
  end

  def test_store_tofu_rejects_rollback_and_conflicting_keys
    store = Ulak::Store.new
    ali = Ulak::Identity.generate(alias_name: "ali")
    card_v1 = ali.card
    assert store.upsert_card(card_v1)
    refute store.upsert_card(card_v1)

    older = Ulak::Identity.new(
      sign_key: ali.sign_key,
      enc_key: ali.enc_key,
      alias_name: "ali",
      created_at: ali.created_at - 10
    ).card
    assert_raises(Ulak::TrustError) { store.upsert_card(older) }

    conflict = Ulak::Identity.new(
      sign_key: ali.sign_key,
      enc_key: Ulak::Crypto.generate_x25519,
      alias_name: "ali",
      created_at: ali.created_at
    ).card
    assert_raises(Ulak::TrustError) { store.upsert_card(conflict) }
  end
end
