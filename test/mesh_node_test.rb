# frozen_string_literal: true

require_relative "test_helper"

class MeshNodeTest < Minitest::Test
  def make_node(name, auto_connect_pex: false, messages: nil, acks: nil)
    id = Ulak::Identity.generate(alias_name: name)
    Ulak::Node.new(
      identity: id,
      host: "127.0.0.1",
      port: 0,
      lan_discovery: false,
      auto_connect_pex: auto_connect_pex,
      on_message: ->(msg) { messages << msg if messages },
      on_ack: ->(msg_id, card) { acks << [msg_id, card["node_id"]] if acks }
    ).start
  end

  def test_direct_encrypted_message_and_ack
    ali_acks = []
    ayse_msgs = []
    ali = make_node("ali", acks: ali_acks)
    ayse = make_node("ayse", messages: ayse_msgs)

    ali.connect("127.0.0.1", ayse.port)
    assert wait_until { ali.store.find_peer("ayse") && ayse.store.find_peer("ali") }

    msg_id = ali.send_message("ayse", "Doğrudan merhaba!")
    assert wait_until { ayse_msgs.size == 1 }
    assert_equal "Doğrudan merhaba!", ayse_msgs.first["body"]
    assert_equal msg_id, ayse_msgs.first["msg_id"]

    assert wait_until { ali_acks.size == 1 }
    assert_equal [msg_id, ayse.identity.node_id], ali_acks.first
  ensure
    ali&.stop
    ayse&.stop
  end

  def test_multihop_relay_cannot_decrypt_envelope
    ali_acks = []
    ayse_msgs = []
    veli_msgs = []

    ali = make_node("ali", auto_connect_pex: false, acks: ali_acks)
    veli = make_node("veli", auto_connect_pex: false, messages: veli_msgs)
    ayse = make_node("ayse", auto_connect_pex: false, messages: ayse_msgs)

    ali.connect("127.0.0.1", veli.port)
    ayse.connect("127.0.0.1", veli.port)

    assert wait_until { ali.store.find_peer("ayse") && ayse.store.find_peer("ali") }
    refute_includes ali.connected_peers, ayse.identity.node_id

    msg_id = ali.send_message("ayse", "Veli bunu okuyamamalı")
    assert wait_until { ayse_msgs.size == 1 }
    assert_equal "Veli bunu okuyamamalı", ayse_msgs.first["body"]
    assert_empty veli_msgs

    assert wait_until { ali_acks.size == 1 }
    assert_equal [msg_id, ayse.identity.node_id], ali_acks.first

    # Confirm Veli cannot decrypt a sealed envelope intended for Ayşe
    env = Ulak::Envelope.seal(sender_identity: ali.identity, recipient_card: ayse.identity.card, body: "gizli")
    assert_raises(Ulak::AuthError) do
      Ulak::Envelope.open(env, recipient_identity: veli.identity, sender_card: ali.identity.card)
    end
  ensure
    ali&.stop
    veli&.stop
    ayse&.stop
  end

  def test_offline_store_and_forward
    ayse_msgs = []
    ali = make_node("ali", auto_connect_pex: false)
    veli = make_node("veli", auto_connect_pex: false)
    ayse = make_node("ayse", auto_connect_pex: false, messages: ayse_msgs)

    # First let Ali learn Ayşe's card via Veli, then disconnect Ayşe
    ali.connect("127.0.0.1", veli.port)
    ayse.connect("127.0.0.1", veli.port)
    assert wait_until { ali.store.find_peer("ayse") }
    ayse_id = ayse.identity
    ayse.stop

    assert wait_until { !veli.connected_peers.include?(ayse_id.node_id) }

    ali.send_message("ayse", "Çevrimdışı not")
    assert wait_until { veli.store.buffered_envelopes_for(ayse_id.node_id).size == 1 }

    # Ayşe comes back online with the same identity and reconnects to Veli
    ayse_back = Ulak::Node.new(
      identity: ayse_id,
      host: "127.0.0.1",
      port: 0,
      lan_discovery: false,
      auto_connect_pex: false,
      on_message: ->(msg) { ayse_msgs << msg }
    ).start
    ayse_back.connect("127.0.0.1", veli.port)

    assert wait_until { ayse_msgs.size == 1 }
    assert_equal "Çevrimdışı not", ayse_msgs.first["body"]
  ensure
    ali&.stop
    veli&.stop
    ayse&.stop
    ayse_back&.stop
  end

  def test_auto_pex_connects_peers_directly
    a = make_node("alpha", auto_connect_pex: true)
    b = make_node("beta", auto_connect_pex: true)
    c = make_node("gamma", auto_connect_pex: true)

    a.connect("127.0.0.1", b.port)
    c.connect("127.0.0.1", b.port)

    assert wait_until(timeout: 5.0) { a.connected_peers.include?(c.identity.node_id) }
    assert wait_until(timeout: 5.0) { c.connected_peers.include?(a.identity.node_id) }
  ensure
    a&.stop
    b&.stop
    c&.stop
  end
end
