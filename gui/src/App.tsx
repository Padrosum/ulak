import { useEffect, useMemo, useState } from "react";
import { Tabs } from "@base-ui/react/tabs";
import { Tooltip } from "@base-ui/react/tooltip";
import { ScrollArea, Separator } from "radix-ui";
import { ArrowLeft, Fingerprint, Plus, ShieldCheck, ShieldAlert } from "lucide-react";
import { connectPeer, fetchState, sendMessage, subscribeEvents, verifyPeer } from "./api";
import type { PeerInfo, UlakState } from "./types";
import { ChatThread } from "./components/chat/ChatThread";
import { CryptoChip } from "./components/chat/CryptoChip";
import { PromptBar } from "./components/chat/PromptBar";
import { ConnectDialog, IdentityDialog, VerifyAlert } from "./components/Dialogs";

function formatEventTime(unixSec: number): string {
  return new Date(unixSec * 1000).toLocaleTimeString("tr-TR", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });
}

function pickInitialPeerId(state: UlakState): string | null {
  const withMessages = state.peers.find((p) => (state.messages[p.node_id]?.length ?? 0) > 0);
  return withMessages?.node_id ?? state.peers[0]?.node_id ?? null;
}

export function App() {
  const [state, setState] = useState<UlakState | null>(null);
  const [online, setOnline] = useState(true);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [connectOpen, setConnectOpen] = useState(false);
  const [identityOpen, setIdentityOpen] = useState(false);
  const [verifyOpen, setVerifyOpen] = useState(false);
  const [mobileChatOpen, setMobileChatOpen] = useState(false);

  useEffect(() => {
    let active = true;
    void fetchState()
      .then((initial) => {
        if (!active) return;
        setState(initial);
        setSelectedId((prev) => prev ?? pickInitialPeerId(initial));
      })
      .catch(() => {
        if (active) setOnline(false);
      });

    const unsubscribe = subscribeEvents(
      (next) => {
        setState(next);
        setSelectedId((prev) => {
          if (prev && next.peers.some((p) => p.node_id === prev)) return prev;
          return pickInitialPeerId(next) ?? prev;
        });
      },
      (status) => setOnline(status)
    );

    return () => {
      active = false;
      unsubscribe();
    };
  }, []);

  const selectedPeer: PeerInfo | null = useMemo(() => {
    if (!state || !selectedId) return null;
    return state.peers.find((p) => p.node_id === selectedId) ?? null;
  }, [state, selectedId]);

  const activeMessages = selectedPeer ? state?.messages[selectedPeer.node_id] ?? [] : [];

  async function handleConnect(addr: string) {
    const res = await connectPeer(addr);
    setSelectedId(res.peer.node_id);
    setMobileChatOpen(true);
    const refreshed = await fetchState();
    setState(refreshed);
  }

  async function handleSend(body: string) {
    if (!selectedPeer) return;
    await sendMessage(selectedPeer.node_id, body);
  }

  async function handleVerify() {
    if (!selectedPeer) return;
    await verifyPeer(selectedPeer.node_id);
    const refreshed = await fetchState();
    setState(refreshed);
  }

  return (
    <Tooltip.Provider delay={250}>
      <div className={`app-shell ${mobileChatOpen ? "app-shell--chat" : ""}`}>
        <aside className="sidebar" aria-label="Düğüm ve eşler">
          <div className="sidebar-brand">
            <div className="brand-mark">
              <span className="brand-title">Ulak</span>
              <span className="brand-ver mono">ulak/1</span>
            </div>
            <span
              className={`bridge-indicator ${online ? "bridge-indicator--on" : "bridge-indicator--off"}`}
              title={online ? "Yerel köprü bağlı" : "Yerel köprü yeniden bağlanıyor"}
            >
              <span className={`status-dot ${online ? "status-dot--online" : "status-dot--offline"}`} />
              <span>{online ? "Açık" : "Bekliyor"}</span>
            </span>
          </div>

          <div className="my-card">
            <Tooltip.Root>
              <Tooltip.Trigger
                type="button"
                className="my-card__btn"
                onClick={() => setIdentityOpen(true)}
              >
                <div className="my-card__top">
                  <span className="my-card__alias">{state?.identity.alias ?? "…"}</span>
                  <Fingerprint size={15} strokeWidth={1.6} aria-hidden="true" />
                </div>
                <div className="my-card__meta mono">
                  <span>{state?.identity.fingerprint ?? "----"}</span>
                  <span>:{state?.identity.port ?? "0"}</span>
                </div>
              </Tooltip.Trigger>
              <Tooltip.Portal>
                <Tooltip.Positioner sideOffset={6}>
                  <Tooltip.Popup className="tooltip-popup">
                    Kimlik kartını ve tam parmak izini aç
                  </Tooltip.Popup>
                </Tooltip.Positioner>
              </Tooltip.Portal>
            </Tooltip.Root>
          </div>

          <div className="sidebar-action">
            <button type="button" className="btn btn--primary btn--full" onClick={() => setConnectOpen(true)}>
              <Plus size={15} strokeWidth={1.8} aria-hidden="true" />
              <span>Düğüme Bağlan</span>
            </button>
          </div>

          <Separator.Root className="separator" />

          <Tabs.Root defaultValue="peers" className="tabs-root">
            <Tabs.List className="tabs-list" aria-label="Görünüm">
              <Tabs.Tab value="peers" className="tab-trigger">
                Eşler <span className="tab-count mono">{state?.peers.length ?? 0}</span>
              </Tabs.Tab>
              <Tabs.Tab value="events" className="tab-trigger">
                Ağ Günlüğü
              </Tabs.Tab>
            </Tabs.List>

            <Tabs.Panel value="peers" className="tab-panel">
              <ScrollArea.Root className="scroll-root">
                <ScrollArea.Viewport className="scroll-viewport">
                  {!state || state.peers.length === 0 ? (
                    <div className="sidebar-empty">
                      <p>Henüz bilinen eş yok.</p>
                      <p className="muted">
                        Bir düğüme bağlanın veya aynı ağda başka bir Ulak düğümü başlatın.
                      </p>
                    </div>
                  ) : (
                    <ul className="peer-list">
                      {state.peers.map((peer) => {
                        const msgs = state.messages[peer.node_id] ?? [];
                        const last = msgs[msgs.length - 1];
                        const isActive = peer.node_id === selectedPeer?.node_id;
                        return (
                          <li key={peer.node_id}>
                            <button
                              type="button"
                              className={`peer-row ${isActive ? "peer-row--active" : ""}`}
                              onClick={() => {
                                setSelectedId(peer.node_id);
                                setMobileChatOpen(true);
                              }}
                            >
                              <div className="peer-row__top">
                                <span className="peer-row__name">
                                  <span
                                    className={`status-dot ${
                                      peer.connected ? "status-dot--online" : "status-dot--relay"
                                    }`}
                                    aria-hidden="true"
                                  />
                                  <span>{peer.alias}</span>
                                </span>
                                <span className="peer-row__trust" aria-label={peer.verified ? "Doğrulandı" : "TOFU"}>
                                  {peer.verified ? (
                                    <ShieldCheck size={14} strokeWidth={1.7} className="text-verified" />
                                  ) : (
                                    <ShieldAlert size={14} strokeWidth={1.6} className="text-tofu" />
                                  )}
                                </span>
                              </div>
                              <div className="peer-row__sub">
                                <span className="mono">{peer.fingerprint.slice(0, 9)}</span>
                                <span>{peer.connected ? "Doğrudan" : "Aktarım"}</span>
                              </div>
                              {last && <p className="peer-row__preview">{last.body}</p>}
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </ScrollArea.Viewport>
                <ScrollArea.Scrollbar className="scroll-bar" orientation="vertical">
                  <ScrollArea.Thumb className="scroll-thumb" />
                </ScrollArea.Scrollbar>
              </ScrollArea.Root>
            </Tabs.Panel>

            <Tabs.Panel value="events" className="tab-panel">
              <ScrollArea.Root className="scroll-root">
                <ScrollArea.Viewport className="scroll-viewport">
                  <ul className="event-list">
                    {(state?.events ?? []).slice().reverse().map((ev, i) => (
                      <li key={`${ev.time}-${i}`} className="event-row">
                        <span className="event-time mono">{formatEventTime(ev.time)}</span>
                        <span className="event-text">{ev.text}</span>
                      </li>
                    ))}
                  </ul>
                </ScrollArea.Viewport>
                <ScrollArea.Scrollbar className="scroll-bar" orientation="vertical">
                  <ScrollArea.Thumb className="scroll-thumb" />
                </ScrollArea.Scrollbar>
              </ScrollArea.Root>
            </Tabs.Panel>
          </Tabs.Root>
        </aside>

        <main className="main-stage" aria-label="Yazışma alanı">
          <header className="chat-header">
            <div className="chat-header__left">
              <button
                type="button"
                className="icon-btn mobile-back"
                aria-label="Eş listesine dön"
                onClick={() => setMobileChatOpen(false)}
              >
                <ArrowLeft size={17} strokeWidth={1.6} />
              </button>
              {selectedPeer ? (
                <div className="chat-peer-head">
                  <div className="chat-peer-head__top">
                    <h1 className="chat-peer-name">{selectedPeer.alias}</h1>
                    <CryptoChip
                      tone={selectedPeer.connected ? "online" : "relay"}
                      label={selectedPeer.connected ? "Doğrudan P2P" : "Aktarım"}
                    />
                    <CryptoChip
                      tone={selectedPeer.verified ? "verified" : "tofu"}
                      label={selectedPeer.verified ? "Doğrulandı" : "TOFU"}
                    />
                  </div>
                  <div className="chat-peer-fp mono">
                    <span>{selectedPeer.fingerprint}</span>
                    <span aria-hidden="true">·</span>
                    <span>E2E ChaCha20-Poly1305</span>
                  </div>
                </div>
              ) : (
                <div className="chat-peer-head">
                  <h1 className="chat-peer-name">Ulak</h1>
                  <div className="chat-peer-fp">Eşler arası şifreli yazışma</div>
                </div>
              )}
            </div>

            {selectedPeer && !selectedPeer.verified && (
              <button type="button" className="btn btn--verify" onClick={() => setVerifyOpen(true)}>
                <ShieldCheck size={14} strokeWidth={1.7} aria-hidden="true" />
                <span>Doğrula</span>
              </button>
            )}
          </header>

          <Separator.Root className="separator" />

          <ChatThread
            peer={selectedPeer}
            messages={activeMessages}
            onOpenConnect={() => setConnectOpen(true)}
          />

          <PromptBar
            peerAlias={selectedPeer?.alias ?? null}
            disabled={!selectedPeer}
            onSend={handleSend}
          />
        </main>

        <ConnectDialog
          open={connectOpen}
          onOpenChange={setConnectOpen}
          onConnect={handleConnect}
        />

        <IdentityDialog
          open={identityOpen}
          onOpenChange={setIdentityOpen}
          identity={state?.identity ?? null}
        />

        {state && selectedPeer && (
          <VerifyAlert
            open={verifyOpen}
            onOpenChange={setVerifyOpen}
            myIdentity={state.identity}
            peer={selectedPeer}
            onConfirm={handleVerify}
          />
        )}
      </div>
    </Tooltip.Provider>
  );
}
