import type { UlakState } from "./types";

async function parseJson<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const message =
      typeof data === "object" && data !== null && "error" in data
        ? String((data as { error: unknown }).error)
        : `İstek hatası (${res.status})`;
    throw new Error(message);
  }
  return data as T;
}

export async function fetchState(): Promise<UlakState> {
  const res = await fetch("/api/state", { cache: "no-store" });
  return parseJson<UlakState>(res);
}

export async function connectPeer(addr: string): Promise<{ ok: boolean; peer: { node_id: string; alias: string; fingerprint: string } }> {
  const res = await fetch("/api/connect", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ addr })
  });
  return parseJson(res);
}

export async function sendMessage(to: string, body: string): Promise<{ msg_id: string; sent_at: number; peer_id: string }> {
  const res = await fetch("/api/messages", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ to, body })
  });
  return parseJson(res);
}

export async function verifyPeer(nodeId: string): Promise<{ ok: boolean; node_id: string }> {
  const res = await fetch("/api/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ node_id: nodeId })
  });
  return parseJson(res);
}

export function subscribeEvents(onState: (state: UlakState) => void, onStatus: (online: boolean) => void): () => void {
  const es = new EventSource("/api/events");

  es.addEventListener("open", () => onStatus(true));
  es.addEventListener("state", (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent<string>).data) as UlakState;
      onState(parsed);
      onStatus(true);
    } catch {
      // Ignore malformed SSE payload
    }
  });
  es.addEventListener("error", () => onStatus(false));

  return () => es.close();
}
