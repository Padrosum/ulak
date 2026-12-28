export interface NodeIdentity {
  alias: string;
  node_id: string;
  fingerprint: string;
  host: string;
  port: number;
}

export interface PeerInfo {
  node_id: string;
  alias: string;
  fingerprint: string;
  connected: boolean;
  verified: boolean;
  addrs: string[];
}

export interface ChatMessage {
  msg_id: string;
  direction: "in" | "out";
  body: string;
  sent_at: number;
  acked: boolean;
}

export interface NetworkEvent {
  time: number;
  text: string;
}

export interface UlakState {
  identity: NodeIdentity;
  peers: PeerInfo[];
  messages: Record<string, ChatMessage[]>;
  events: NetworkEvent[];
}
