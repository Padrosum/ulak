# frozen_string_literal: true

require_relative "test_helper"

class TransportTest < Minitest::Test
  def perform_handshake(id_a, id_b, rekey_interval: Ulak::DEFAULT_REKEY_INTERVAL)
    s_a, s_b = Socket.pair(:UNIX, :STREAM, 0)
    t_a = nil
    t_b = nil
    th = Thread.new do
      t_b = Ulak::Transport.handshake_responder(io: s_b, identity: id_b, rekey_interval: rekey_interval)
    end
    t_a = Ulak::Transport.handshake_initiator(io: s_a, identity: id_a, rekey_interval: rekey_interval)
    th.join
    [t_a, t_b, s_a, s_b]
  end

  def test_handshake_and_bidirectional_messages_with_rekey
    ali = Ulak::Identity.generate(alias_name: "ali")
    ayse = Ulak::Identity.generate(alias_name: "ayse")
    t_a, t_b = perform_handshake(ali, ayse, rekey_interval: 3)

    assert_equal ayse.node_id, t_a.peer_node_id
    assert_equal ali.node_id, t_b.peer_node_id

    10.times do |i|
      t_a.send_message({ "n" => i, "text" => "ali->ayse #{i}" })
      assert_equal({ "n" => i, "text" => "ali->ayse #{i}" }, t_b.recv_message)

      t_b.send_message({ "n" => i, "text" => "ayse->ali #{i}" })
      assert_equal({ "n" => i, "text" => "ayse->ali #{i}" }, t_a.recv_message)
    end
  ensure
    t_a&.close
    t_b&.close
  end

  def test_rejects_self_connection
    ali = Ulak::Identity.generate(alias_name: "ali")
    s_a, s_b = Socket.pair(:UNIX, :STREAM, 0)
    err_b = nil
    th = Thread.new do
      begin
        Ulak::Transport.handshake_responder(io: s_b, identity: ali)
      rescue Ulak::HandshakeError => e
        err_b = e
      ensure
        s_b.close unless s_b.closed?
      end
    end

    assert_raises(Ulak::HandshakeError) do
      Ulak::Transport.handshake_initiator(io: s_a, identity: ali)
    end
    th.join
    assert_instance_of Ulak::HandshakeError, err_b
  ensure
    s_a&.close unless s_a&.closed?
    s_b&.close unless s_b&.closed?
  end

  def test_tampered_frame_raises_auth_error
    ali = Ulak::Identity.generate(alias_name: "ali")
    ayse = Ulak::Identity.generate(alias_name: "ayse")

    t_raw, t_peer, s_raw, _s_b = perform_handshake(ali, ayse)
    t_raw.send_message({ "ok" => 1 })
    assert_equal({ "ok" => 1 }, t_peer.recv_message)

    # Expected counter is 1; inject frame with counter 99 -> ProtocolError
    bad_frame = [99].pack("Q>") + ("\x00".b * 24)
    Ulak::Frame.write(s_raw, bad_frame)
    assert_raises(Ulak::ProtocolError) { t_peer.recv_message }

    # Send a frame with expected counter 0 but bad tag -> AuthError
    t_raw2, t_peer2, s_raw2, _s_b2 = perform_handshake(ali, ayse)
    bad_tag_frame = [0].pack("Q>") + ("\xAA".b * 24)
    Ulak::Frame.write(s_raw2, bad_tag_frame)
    assert_raises(Ulak::AuthError) { t_peer2.recv_message }
  ensure
    t_raw&.close
    t_peer&.close
    t_raw2&.close
    t_peer2&.close
  end
end
