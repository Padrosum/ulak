import { useState, type FormEvent } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { AlertDialog } from "radix-ui";
import { Check, Copy, Plug, ShieldCheck, X } from "lucide-react";
import type { NodeIdentity, PeerInfo } from "../types";

interface ConnectDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onConnect: (addr: string) => Promise<void>;
}

export function ConnectDialog({ open, onOpenChange, onConnect }: ConnectDialogProps) {
  const [addr, setAddr] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const cleaned = addr.trim();
    if (!cleaned) {
      setError("Lütfen host:port adresi girin.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      await onConnect(cleaned);
      setAddr("");
      onOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Bağlantı kurulamadı");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Dialog.Root open={open} onOpenChange={(next) => { setError(null); onOpenChange(next); }}>
      <Dialog.Portal>
        <Dialog.Backdrop className="dialog-backdrop" />
        <Dialog.Popup className="dialog-popup">
          <div className="dialog-header">
            <div className="dialog-title-row">
              <Plug size={17} strokeWidth={1.6} aria-hidden="true" />
              <Dialog.Title className="dialog-title">Düğüme Bağlan</Dialog.Title>
            </div>
            <Dialog.Close className="icon-btn" aria-label="Kapat">
              <X size={16} strokeWidth={1.6} />
            </Dialog.Close>
          </div>

          <Dialog.Description className="dialog-desc">
            Merkezi sunucu olmadan doğrudan TCP bağlantısı kurmak için eşin dinlediği{" "}
            <span className="mono">host:port</span> adresini girin.
          </Dialog.Description>

          <form onSubmit={(e) => void handleSubmit(e)} className="dialog-form">
            <label className="field-label" htmlFor="peer-addr-input">
              Hedef Düğüm Adresi
            </label>
            <input
              id="peer-addr-input"
              className="text-input mono"
              type="text"
              placeholder="127.0.0.1:5001"
              value={addr}
              autoFocus
              disabled={submitting}
              onChange={(e) => setAddr(e.target.value)}
            />
            {error && (
              <p className="field-error" role="alert">
                {error}
              </p>
            )}
            <div className="dialog-actions">
              <Dialog.Close className="btn btn--ghost" type="button">
                Vazgeç
              </Dialog.Close>
              <button type="submit" className="btn btn--primary" disabled={submitting}>
                {submitting ? "Bağlanılıyor…" : "Bağlan"}
              </button>
            </div>
          </form>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

interface IdentityDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  identity: NodeIdentity | null;
}

export function IdentityDialog({ open, onOpenChange, identity }: IdentityDialogProps) {
  const [copied, setCopied] = useState<string | null>(null);

  async function copy(label: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(label);
      window.setTimeout(() => setCopied(null), 1500);
    } catch {
      setCopied(null);
    }
  }

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Backdrop className="dialog-backdrop" />
        <Dialog.Popup className="dialog-popup">
          <div className="dialog-header">
            <Dialog.Title className="dialog-title">Kimlik Kartım</Dialog.Title>
            <Dialog.Close className="icon-btn" aria-label="Kapat">
              <X size={16} strokeWidth={1.6} />
            </Dialog.Close>
          </div>
          <Dialog.Description className="dialog-desc">
            Bu bilgiler yerel cihazınızda üretilen Ed25519 / X25519 anahtar çiftinden türetilir.
          </Dialog.Description>

          {identity && (
            <div className="identity-grid">
              <div className="identity-item">
                <span className="identity-label">Görünen Ad</span>
                <span className="identity-value">{identity.alias}</span>
              </div>

              <div className="identity-item">
                <span className="identity-label">Dinlenen Adres</span>
                <div className="identity-copy-row">
                  <code className="mono">{`${identity.host}:${identity.port}`}</code>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="Adresi kopyala"
                    onClick={() => void copy("addr", `${identity.host}:${identity.port}`)}
                  >
                    {copied === "addr" ? <Check size={14} /> : <Copy size={14} />}
                  </button>
                </div>
              </div>

              <div className="identity-item">
                <span className="identity-label">Parmak İzi (kanal dışı doğrulama)</span>
                <div className="identity-copy-row">
                  <code className="mono fp-large">{identity.fingerprint}</code>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="Parmak izini kopyala"
                    onClick={() => void copy("fp", identity.fingerprint)}
                  >
                    {copied === "fp" ? <Check size={14} /> : <Copy size={14} />}
                  </button>
                </div>
              </div>

              <div className="identity-item">
                <span className="identity-label">Tam Node ID</span>
                <div className="identity-copy-row">
                  <code className="mono node-id-full">{identity.node_id}</code>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="Node ID kopyala"
                    onClick={() => void copy("id", identity.node_id)}
                  >
                    {copied === "id" ? <Check size={14} /> : <Copy size={14} />}
                  </button>
                </div>
              </div>
            </div>
          )}

          <div className="dialog-actions">
            <Dialog.Close className="btn btn--primary" type="button">
              Tamam
            </Dialog.Close>
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

interface VerifyAlertProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  myIdentity: NodeIdentity;
  peer: PeerInfo;
  onConfirm: () => Promise<void>;
}

export function VerifyAlert({ open, onOpenChange, myIdentity, peer, onConfirm }: VerifyAlertProps) {
  const [busy, setBusy] = useState(false);

  async function confirm() {
    setBusy(true);
    try {
      await onConfirm();
      onOpenChange(false);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AlertDialog.Root open={open} onOpenChange={onOpenChange}>
      <AlertDialog.Portal>
        <AlertDialog.Overlay className="dialog-backdrop" />
        <AlertDialog.Content className="dialog-popup">
          <div className="dialog-title-row">
            <ShieldCheck size={18} strokeWidth={1.6} className="text-verified" aria-hidden="true" />
            <AlertDialog.Title className="dialog-title">Parmak İzi Doğrulama</AlertDialog.Title>
          </div>
          <AlertDialog.Description className="dialog-desc">
            Araya giren (MITM) saldırılara karşı aşağıdaki parmak izini <strong>{peer.alias}</strong> ile
            farklı bir kanaldan (yüz yüze, sesli vb.) karşılaştırın.
          </AlertDialog.Description>

          <div className="fp-compare">
            <div className="fp-box">
              <span className="identity-label">Sen ({myIdentity.alias})</span>
              <code className="mono fp-large">{myIdentity.fingerprint}</code>
            </div>
            <div className="fp-box fp-box--peer">
              <span className="identity-label">{peer.alias}</span>
              <code className="mono fp-large">{peer.fingerprint}</code>
            </div>
          </div>

          <div className="dialog-actions">
            <AlertDialog.Cancel asChild>
              <button type="button" className="btn btn--ghost" disabled={busy}>
                Vazgeç
              </button>
            </AlertDialog.Cancel>
            <AlertDialog.Action asChild>
              <button
                type="button"
                className="btn btn--verified"
                disabled={busy}
                onClick={(e) => {
                  e.preventDefault();
                  void confirm();
                }}
              >
                {busy ? "Kaydediliyor…" : "Eşleşiyor, Doğrulandı İşaretle"}
              </button>
            </AlertDialog.Action>
          </div>
        </AlertDialog.Content>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  );
}
