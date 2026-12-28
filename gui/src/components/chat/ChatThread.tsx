import { useEffect, useRef } from "react";
import { ScrollArea } from "radix-ui";
import { Lock, ArrowUpRight } from "lucide-react";
import type { ChatMessage, PeerInfo } from "../../types";
import { DeliveryMark } from "./CryptoChip";

interface ChatThreadProps {
  peer: PeerInfo | null;
  messages: ChatMessage[];
  onOpenConnect: () => void;
}

function formatTime(unixSec: number): string {
  const d = new Date(unixSec * 1000);
  return d.toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" });
}

export function ChatThread({ peer, messages, onOpenConnect }: ChatThreadProps) {
  const bottomRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [messages.length, peer?.node_id]);

  if (!peer) {
    return (
      <div className="empty-stage">
        <div className="empty-stage__seal" aria-hidden="true">
          <Lock size={22} strokeWidth={1.5} />
        </div>
        <h2 className="empty-stage__title">Merkezi sunucusuz, uçtan uca şifreli yazışma</h2>
        <p className="empty-stage__desc">
          Yazışmaya başlamak için soldan bir eş seçin veya bilinen bir düğümün{" "}
          <span className="mono">host:port</span> adresine doğrudan bağlanın.
        </p>
        <button type="button" className="btn btn--primary" onClick={onOpenConnect}>
          <span>Düğüme Bağlan</span>
          <ArrowUpRight size={15} strokeWidth={1.6} aria-hidden="true" />
        </button>
      </div>
    );
  }

  return (
    <ScrollArea.Root className="scroll-root thread-scroll">
      <ScrollArea.Viewport className="scroll-viewport thread-viewport">
        <div className="thread-inner">
          <div className="thread-notice">
            <Lock size={13} strokeWidth={1.6} aria-hidden="true" />
            <span>
              Bu konuşmadaki mesajlar geçici <strong>X25519</strong> ve{" "}
              <strong>ChaCha20-Poly1305</strong> ile şifrelenir; ara düğümler içeriği okuyamaz.
            </span>
          </div>

          {messages.length === 0 ? (
            <div className="thread-empty">
              <p>
                <strong>{peer.alias}</strong> ile henüz mesaj yok.
              </p>
              <p className="muted">
                {peer.connected
                  ? "İlk şifreli mesajınızı aşağıdan gönderebilirsiniz."
                  : "Doğrudan bağlı değilsiniz; mesajınız bağlı aktarıcı düğümler üzerinden şifreli zarf halinde iletilecektir."}
              </p>
            </div>
          ) : (
            <ol className="message-list" aria-label={`${peer.alias} ile mesajlar`}>
              {messages.map((msg) => {
                const outgoing = msg.direction === "out";
                return (
                  <li
                    key={msg.msg_id}
                    className={`message-row ${outgoing ? "message-row--out" : "message-row--in"}`}
                  >
                    <article className={`message-card ${outgoing ? "message-card--out" : "message-card--in"}`}>
                      <div className="message-meta">
                        <span className="message-author">{outgoing ? "Sen" : peer.alias}</span>
                        <span className="message-time mono">{formatTime(msg.sent_at)}</span>
                        <span className="message-id mono">#{msg.msg_id.slice(0, 6)}</span>
                      </div>
                      <p className="message-body">{msg.body}</p>
                      {outgoing && (
                        <div className="message-footer">
                          <DeliveryMark acked={msg.acked} />
                        </div>
                      )}
                    </article>
                  </li>
                );
              })}
            </ol>
          )}
          <div ref={bottomRef} />
        </div>
      </ScrollArea.Viewport>
      <ScrollArea.Scrollbar className="scroll-bar" orientation="vertical">
        <ScrollArea.Thumb className="scroll-thumb" />
      </ScrollArea.Scrollbar>
    </ScrollArea.Root>
  );
}
