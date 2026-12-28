# frozen_string_literal: true

module Ulak
  PROTO_VERSION = "ulak/1"
  MAX_FRAME_BYTES = 1_048_576
  DEFAULT_TTL = 6
  DEFAULT_REKEY_INTERVAL = 1_000
  DEFAULT_DISCOVERY_PORT = 41_337

  class Error < StandardError; end
  class CryptoError < Error; end
  class ProtocolError < Error; end
  class HandshakeError < ProtocolError; end
  class AuthError < Error; end
  class TrustError < Error; end
  class FrameError < ProtocolError; end
end

require_relative "ulak/crypto"
require_relative "ulak/identity"
require_relative "ulak/frame"
require_relative "ulak/transport"
require_relative "ulak/envelope"
require_relative "ulak/store"
require_relative "ulak/discovery"
require_relative "ulak/node"
require_relative "ulak/web_bridge"
