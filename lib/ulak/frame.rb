# frozen_string_literal: true

module Ulak
  module Frame
    module_function

    def write(io, payload)
      bytes = payload.b
      if bytes.empty? || bytes.bytesize > MAX_FRAME_BYTES
        raise FrameError, "geçersiz çerçeve boyutu: #{bytes.bytesize}"
      end

      io.write([bytes.bytesize].pack("N") + bytes)
      io.flush
    end

    def read(io, max_bytes: MAX_FRAME_BYTES)
      header = read_exact(io, 4, allow_clean_eof: true)
      return nil if header.nil?

      len = header.unpack1("N")
      if len == 0 || len > max_bytes
        raise FrameError, "çerçeve boyutu sınır dışı: #{len}"
      end

      read_exact(io, len, allow_clean_eof: false)
    end

    def read_exact(io, count, allow_clean_eof:)
      buf = String.new(encoding: Encoding::BINARY)
      while buf.bytesize < count
        chunk = io.read(count - buf.bytesize)
        if chunk.nil? || chunk.empty?
          return nil if allow_clean_eof && buf.empty?

          raise FrameError, "bağlantı çerçeve ortasında kapandı"
        end
        buf << chunk.b
      end
      buf
    end
  end
end
