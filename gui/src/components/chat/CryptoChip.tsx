import { CheckCircle2, Radio, ShieldAlert, ShieldCheck, Lock } from "lucide-react";

type ChipTone = "verified" | "tofu" | "online" | "relay" | "crypto";

interface CryptoChipProps {
  tone: ChipTone;
  label: string;
}

export function CryptoChip({ tone, label }: CryptoChipProps) {
  const icon = (() => {
    switch (tone) {
      case "verified":
        return <ShieldCheck size={13} strokeWidth={1.6} aria-hidden="true" />;
      case "tofu":
        return <ShieldAlert size={13} strokeWidth={1.6} aria-hidden="true" />;
      case "online":
        return <span className="status-dot status-dot--online" aria-hidden="true" />;
      case "relay":
        return <Radio size={12} strokeWidth={1.6} aria-hidden="true" />;
      case "crypto":
        return <Lock size={12} strokeWidth={1.6} aria-hidden="true" />;
    }
  })();

  return (
    <span className={`chip chip--${tone}`}>
      {icon}
      <span>{label}</span>
    </span>
  );
}

export function DeliveryMark({ acked }: { acked: boolean }) {
  return (
    <span className={`delivery-mark ${acked ? "delivery-mark--acked" : ""}`}>
      {acked ? (
        <>
          <CheckCircle2 size={12} strokeWidth={1.7} aria-hidden="true" />
          <span>Teslim</span>
        </>
      ) : (
        <span>İletildi</span>
      )}
    </span>
  );
}
