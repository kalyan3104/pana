import { useState } from "react";

const DEFAULT_NODE_URL =
  import.meta.env.VITE_NODE_API_URL || "http://127.0.0.1:29380";
const DEFAULT_AI_URL =
  import.meta.env.VITE_AI_API_URL || "http://127.0.0.1:8000";

function formatPana(units: number): string {
  const whole = Math.floor(units / 100_000_000);
  const frac = Math.abs(units % 100_000_000)
    .toString()
    .padStart(8, "0");
  return `${whole}.${frac} PANA`;
}

export default function App() {
  const [nodeUrl, setNodeUrl] = useState(DEFAULT_NODE_URL);
  const [address, setAddress] = useState("");
  const [addrInfo, setAddrInfo] = useState<any>(null);
  const [rawTxHex, setRawTxHex] = useState("");
  const [broadcastResult, setBroadcastResult] = useState<any>(null);
  const [aiQuestion, setAiQuestion] = useState("How do I back up my PANA wallet safely?");
  const [aiReply, setAiReply] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  async function loadAddress() {
    setError(null);
    try {
      const res = await fetch(`${nodeUrl}/api/v1/address/${encodeURIComponent(address.trim())}`);
      if (!res.ok) throw new Error(await res.text());
      setAddrInfo(await res.json());
    } catch (e: any) {
      setError(e.message);
    }
  }

  async function broadcastSignedTx() {
    setError(null);
    try {
      const res = await fetch(`${nodeUrl}/api/v1/tx/broadcast`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw_tx_hex: rawTxHex.trim() }),
      });
      if (!res.ok) throw new Error(await res.text());
      setBroadcastResult(await res.json());
    } catch (e: any) {
      setError(e.message);
    }
  }

  async function askWalletAi() {
    setError(null);
    const words = aiQuestion.trim().split(/\s+/);
    if ((words.length === 12 || words.length === 24) && words.every((w) => /^[a-z]+$/.test(w))) {
      setError("Blocked: Never enter a 12- or 24-word seed phrase into the AI assistant.");
      return;
    }
    try {
      const res = await fetch(`${DEFAULT_AI_URL}/api/ai/wallet/ask`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          question: aiQuestion,
          address: address.trim() || null,
          node_api_url: nodeUrl,
        }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.detail || "AI request failed");
      setAiReply(body);
    } catch (e: any) {
      setError(`AI Assistant unavailable (wallet functions still work offline): ${e.message}`);
    }
  }

  return (
    <div style={{ maxWidth: 960, margin: "0 auto", padding: 24, fontFamily: "system-ui", color: "#e6edf7", background: "#0b101b", minHeight: "100vh" }}>
      <h1>PANA Non-Custodial Wallet Interface</h1>
      <p style={{ color: "#8ea0bf" }}>
        Private keys &amp; seed phrases are encrypted locally via <code>pana-cli</code> and are NEVER transmitted to the node or AI service.
      </p>

      <div style={{ marginBottom: 16 }}>
        <label>Node API URL: </label>
        <input style={{ padding: 8, width: 280 }} value={nodeUrl} onChange={(e) => setNodeUrl(e.target.value)} />
      </div>

      {error && <div style={{ color: "#f87171", marginBottom: 12 }}>{error}</div>}

      <section style={{ background: "#131b2e", padding: 16, borderRadius: 10, marginBottom: 16 }}>
        <h2>Inspect Address Balance &amp; UTXOs</h2>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            style={{ flex: 1, padding: 8 }}
            placeholder="Enter Bech32 PANA address (pana1q..., tpana1q..., rpana1q...)"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
          />
          <button style={{ padding: "8px 16px" }} onClick={loadAddress}>Check Balance</button>
        </div>
        {addrInfo && (
          <div style={{ marginTop: 12 }}>
            <div>Confirmed: <strong>{formatPana(addrInfo.confirmed_balance)}</strong></div>
            <div>Spendable: <strong>{formatPana(addrInfo.spendable_balance)}</strong></div>
            <div>Immature Coinbase: <strong>{formatPana(addrInfo.immature_balance)}</strong></div>
            <div>Pending Outgoing: <strong>{formatPana(addrInfo.pending_outgoing)}</strong></div>
            <pre style={{ background: "#080d17", padding: 10, overflow: "auto" }}>{JSON.stringify(addrInfo.utxos, null, 2)}</pre>
          </div>
        )}
      </section>

      <section style={{ background: "#131b2e", padding: 16, borderRadius: 10, marginBottom: 16 }}>
        <h2>Broadcast Locally-Signed Transaction</h2>
        <p style={{ color: "#8ea0bf", fontSize: 14 }}>
          Sign offline using <code>pana-cli wallet send</code> or <code>pana-wallet</code>, then paste raw signed transaction hex here to broadcast.
        </p>
        <textarea
          rows={3}
          style={{ width: "100%", padding: 8 }}
          placeholder="Raw signed transaction hex..."
          value={rawTxHex}
          onChange={(e) => setRawTxHex(e.target.value)}
        />
        <button style={{ marginTop: 8, padding: "8px 16px" }} onClick={broadcastSignedTx}>Broadcast Signed Tx</button>
        {broadcastResult && <pre style={{ background: "#080d17", padding: 10 }}>{JSON.stringify(broadcastResult, null, 2)}</pre>}
      </section>

      <section style={{ background: "#131b2e", padding: 16, borderRadius: 10 }}>
        <h2>PANA AI Wallet Assistant (Read-Only · Key-Isolated)</h2>
        <div style={{ display: "flex", gap: 8 }}>
          <input
            style={{ flex: 1, padding: 8 }}
            value={aiQuestion}
            onChange={(e) => setAiQuestion(e.target.value)}
          />
          <button style={{ padding: "8px 16px" }} onClick={askWalletAi}>Ask Assistant</button>
        </div>
        {aiReply && <pre style={{ background: "#080d17", padding: 10, marginTop: 10 }}>{JSON.stringify(aiReply, null, 2)}</pre>}
      </section>
    </div>
  );
}

