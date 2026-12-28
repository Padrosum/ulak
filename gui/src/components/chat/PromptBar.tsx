import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { ArrowUp, Lock } from "lucide-react";

interface PromptBarProps {
  peerAlias: string | null;
  disabled: boolean;
  onSend: (body: string) => Promise<void>;
}

/**
 * Inspired by beautifului.dev prompt-bar pattern (MIT).
 * Keeps keyboard ergonomics tight: Enter sends, Shift+Enter inserts a newline.
 */
export function PromptBar({ peerAlias, disabled, onSend }: PromptBarProps) {
  const [text, setText] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`;
  }, [text]);

  async function submit() {
    const trimmed = text.trim();
    if (!trimmed || disabled || sending) return;

    setSending(true);
    setError(null);
    try {
      await onSend(trimmed);
      setText("");
      textareaRef.current?.focus();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Mesaj gönderilemedi");
    } finally {
      setSending(false);
    }
  }

  function handleKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      void submit();
    }
  }

  return (
    <div className="prompt-dock">
      {error && (
        <div className="prompt-error" role="alert">
          {error}
        </div>
      )}
      <div className={`prompt-bar ${disabled ? "prompt-bar--disabled" : ""}`}>
        <textarea
          ref={textareaRef}
          className="prompt-input"
          rows={1}
          value={text}
          disabled={disabled || sending}
          placeholder={peerAlias ? `${peerAlias} için şifreli mesaj yaz…` : "Önce bir eş seçin"}
          aria-label="Şifreli mesaj metni"
          onChange={(e) => setText(e.target.value)}
          onKeyDown={handleKeyDown}
        />
        <div className="prompt-bar__footer">
          <span className="prompt-hint">
            <Lock size={12} strokeWidth={1.6} aria-hidden="true" />
            <span>Ed25519 imzalı zarf · Enter gönder, Shift+Enter satır</span>
          </span>
          <button
            type="button"
            className="btn btn--send"
            disabled={disabled || sending || text.trim().length === 0}
            aria-label="Mesajı gönder"
            onClick={() => void submit()}
          >
            <span>{sending ? "Şifreleniyor…" : "Gönder"}</span>
            <ArrowUp size={15} strokeWidth={1.8} aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );
}
