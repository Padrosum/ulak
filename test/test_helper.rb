# frozen_string_literal: true

require "minitest/autorun"
require "socket"
require "tmpdir"
require "ulak"

def wait_until(timeout: 3.0, interval: 0.02)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
  until yield
    return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

    sleep interval
  end
  true
end
