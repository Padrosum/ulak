# frozen_string_literal: true

require "fileutils"
require "json"

module Ulak
  class Store
    MAX_SEEN_IDS = 4_096
    MAX_BUFFERED = 256
    BUFFER_TTL_SECONDS = 3_600

    def initialize(path: nil)
      @path = path
      @mutex = Mutex.new
      @cards = {}       # node_id => card hash
      @verified = {}    # node_id => bool
      @addrs = {}       # node_id => ["host:port", ...]
      @seen = {}        # id => timestamp
      @buffered = {}    # msg_id => { "envelope" => env, "stored_at" => int }
      load_from_disk if @path && File.exist?(@path)
    end

    def upsert_card(card)
      Identity.verify_card(card)
      node_id = card["node_id"]
      changed = false

      @mutex.synchronize do
        existing = @cards[node_id]
        if existing
          if card["created_at"] < existing["created_at"]
            raise TrustError, "kimlik kartı geri tarihli (#{Crypto.fingerprint(node_id)})"
          end

          if card["created_at"] == existing["created_at"]
            if card["enc_pub"] != existing["enc_pub"] || card["sign_pub"] != existing["sign_pub"]
              raise TrustError, "aynı tarihli çelişkili kimlik kartı (#{Crypto.fingerprint(node_id)})"
            end

            return false
          end
        end

        @cards[node_id] = card.dup
        @verified[node_id] ||= false
        changed = true
        persist_locked
      end

      changed
    end

    def get_card(node_id)
      @mutex.synchronize { @cards[node_id]&.dup }
    end

    def all_cards
      @mutex.synchronize { @cards.values.map(&:dup) }
    end

    def find_peer(query)
      q = query.to_s.strip
      return nil if q.empty?

      ql = q.downcase
      @mutex.synchronize do
        exact_id = @cards[ql]
        return exact_id.dup if exact_id

        alias_matches = @cards.values.select { |c| c["alias"].downcase == ql }
        return alias_matches.first.dup if alias_matches.size == 1

        prefix_matches = @cards.values.select { |c| c["node_id"].start_with?(ql) }
        return prefix_matches.first.dup if prefix_matches.size == 1

        nil
      end
    end

    def mark_verified(node_id)
      @mutex.synchronize do
        return false unless @cards.key?(node_id)

        @verified[node_id] = true
        persist_locked
        true
      end
    end

    def verified?(node_id)
      @mutex.synchronize { !!@verified[node_id] }
    end

    def add_addr(node_id, host, port)
      p = port.to_i
      return if p <= 0 || host.to_s.empty?

      addr = "#{host}:#{p}"
      @mutex.synchronize do
        list = (@addrs[node_id] ||= [])
        return if list.include?(addr)

        list.unshift(addr)
        list.slice!(5..) if list.size > 5
        persist_locked
      end
    end

    def known_addrs(exclude_id: nil)
      @mutex.synchronize do
        result = []
        @addrs.each do |node_id, list|
          next if exclude_id && node_id == exclude_id

          list.each { |addr| result << { "node_id" => node_id, "addr" => addr } }
        end
        result
      end
    end

    def seen?(id)
      @mutex.synchronize { @seen.key?(id) }
    end

    def mark_seen(id)
      @mutex.synchronize do
        return false if @seen.key?(id)

        @seen[id] = Time.now.to_i
        if @seen.size > MAX_SEEN_IDS
          excess = @seen.size - MAX_SEEN_IDS
          @seen.keys.first(excess).each { |k| @seen.delete(k) }
        end
        true
      end
    end

    def buffer_envelope(envelope)
      msg_id = envelope["msg_id"]
      return false unless msg_id.is_a?(String)

      now = Time.now.to_i
      @mutex.synchronize do
        prune_buffered_locked(now)
        return false if @buffered.key?(msg_id)

        if @buffered.size >= MAX_BUFFERED
          oldest_key = @buffered.min_by { |_, v| v["stored_at"] }&.first
          @buffered.delete(oldest_key) if oldest_key
        end
        @buffered[msg_id] = { "envelope" => envelope.dup, "stored_at" => now }
        true
      end
    end

    def buffered_envelopes_for(recipient_id)
      now = Time.now.to_i
      @mutex.synchronize do
        prune_buffered_locked(now)
        @buffered.values
                 .select { |entry| entry["envelope"]["recipient_id"] == recipient_id }
                 .map { |entry| entry["envelope"].dup }
      end
    end

    def all_buffered
      now = Time.now.to_i
      @mutex.synchronize do
        prune_buffered_locked(now)
        @buffered.values.map { |entry| entry["envelope"].dup }
      end
    end

    def drop_buffered(msg_id)
      @mutex.synchronize { !!@buffered.delete(msg_id) }
    end

    private

    def prune_buffered_locked(now)
      cutoff = now - BUFFER_TTL_SECONDS
      @buffered.delete_if { |_, entry| entry["stored_at"] < cutoff }
    end

    def load_from_disk
      data = JSON.parse(File.read(@path))
      @mutex.synchronize do
        (data["cards"] || {}).each do |node_id, card|
          begin
            Identity.verify_card(card)
            @cards[node_id] = card if card["node_id"] == node_id
          rescue AuthError
            next
          end
        end
        @verified = (data["verified"] || {}).transform_values { |v| !!v }
        @addrs = (data["addrs"] || {}).transform_values { |v| Array(v).map(&:to_s).first(5) }
      end
    rescue JSON::ParserError, Errno::ENOENT
      nil
    end

    def persist_locked
      return unless @path

      dir = File.dirname(@path)
      FileUtils.mkdir_p(dir)
      File.chmod(0o700, dir)
      payload = {
        "cards" => @cards,
        "verified" => @verified,
        "addrs" => @addrs
      }
      tmp = "#{@path}.tmp.#{Process.pid}"
      File.write(tmp, JSON.pretty_generate(payload))
      File.chmod(0o600, tmp)
      File.rename(tmp, @path)
    end
  end
end
