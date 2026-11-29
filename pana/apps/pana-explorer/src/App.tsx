import { useEffect, useState } from "react";

const DEFAULT_NODE_URL =
  import.meta.env.VITE_NODE_API_URL || "http://127.0.0.1:29380";
const DEFAULT_AI_URL =
  import.meta.env.VITE_AI_API_URL || "http://127.0.0.1:8000";

function formatPana(baseUnits: number): string {
  const whole = Math.floor(baseUnits / 100_000_000);
  const frac = Math.abs(baseUnits % 100_000_000)
    .toString()
    .padStart(8, "0");
  return `${whole}.${frac} PANA`;
}

interface BlockRow {
  height: number;
  hash: string;
  prev_block_hash: string;
  timestamp: number;
  bits: string;
  nonce: number;
  tx_count: number;
  subsidy: number;
  total_fees: number;
}

export default function App() {
  const [nodeUrl, setNodeUrl] = useState(DEFAULT_NODE_URL);
  const [summaryWrap, setSummaryWrap] = useState<any>(null);
  const [blocks, setBlocks] = useState<BlockRow[]>([]);
  const [mempool, setMempool] = useState<any>(null);
  const [peers, setPeers] = useState<any>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchResult, setSearchResult] = useState<any>(null);
  const [aiReport, setAiReport] = useState<any>(null);
  const [aiAlerts, setAiAlerts] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const [sRes, bRes, mRes, pRes] = await Promise.all([
        fetch(`${nodeUrl}/api/v1/chain/summary`),
        fetch(`${nodeUrl}/api/v1/blocks?limit=15`),
        fetch(`${nodeUrl}/api/v1/mempool`),
        fetch(`${nodeUrl}/api/v1/peers`),
      ]);
      if (!sRes.ok) throw new Error(`Node API returned ${sRes.status}`);
      setSummaryWrap(await sRes.json());
      setBlocks((await bRes.json()).blocks || []);
      setMempool(await mRes.json());
      setPeers(await pRes.json());
    } catch (e: any) {
      setError(`Unable to reach PANA node at ${nodeUrl}: ${e.message}`);
    }
  }

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [nodeUrl]);

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) return;
    setError(null);
    setSearchResult(null);
    try {
      if (q.startsWith("pana1") || q.startsWith("tpana1") || q.startsWith("rpana1") || q.startsWith("cpana1")) {
        const res = await fetch(`${nodeUrl}/api/v1/address/${encodeURIComponent(q)}`);
        setSearchResult({ kind: "address", data: await res.json() });
      } else if (/^\d+$/.test(q)) {
        const res = await fetch(`${nodeUrl}/api/v1/blocks/${q}`);
        setSearchResult({ kind: "block", data: await res.json() });
      } else {
        const txRes = await fetch(`${nodeUrl}/api/v1/tx/${encodeURIComponent(q)}`);
        if (txRes.ok) {
          setSearchResult({ kind: "tx", data: await txRes.json() });
        } else {
          const blkRes = await fetch(`${nodeUrl}/api/v1/blocks/${encodeURIComponent(q)}`);
          if (!blkRes.ok) throw new Error("No matching block, transaction, or address found.");
          setSearchResult({ kind: "block", data: await blkRes.json() });
        }
      }
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function runAiInsights() {
    try {
      const [repRes, secRes] = await Promise.all([
        fetch(`${DEFAULT_AI_URL}/api/ai/analyst/report`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ node_api_url: nodeUrl }),
        }),
        fetch(`${DEFAULT_AI_URL}/api/ai/security/analyze`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ node_api_url: nodeUrl }),
        }),
      ]);
      setAiReport(await repRes.json());
      setAiAlerts(await secRes.json());
    } catch {
      setAiReport({
        offline: true,
        note: "AI service is offline. PANA Layer-1 consensus and explorer continue operating independently.",
      });
    }
  }

  const s = summaryWrap?.summary;

  return (
    <div className="container">
      <div className="header">
        <div className="brand">
          <h1>PANA Blockchain Explorer</h1>
          <p>Independent Layer-1 Proof-of-Work Explorer · Live Node Data Only</p>
        </div>
        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          <span className="badge green">Source: consensus_node</span>
          <input
            style={{ width: "240px" }}
            value={nodeUrl}
            onChange={(e) => setNodeUrl(e.target.value)}
            aria-label="Node API URL"
          />
          <button className="secondary" onClick={refresh}>
            Refresh
          </button>
        </div>
      </div>

      <form className="search-row" onSubmit={handleSearch}>
        <input
          placeholder="Search block height, block hash, txid, or Bech32 PANA address..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />
        <button type="submit">Inspect</button>
      </form>

      {error && <div className="error">{error}</div>}

      {s && (
        <div className="grid">
          <div className="card">
            <div className="label">Network / Height</div>
            <div className="value">
              {s.network} · #{s.height}
            </div>
          </div>
          <div className="card">
            <div className="label">Current Block Reward</div>
            <div className="value">{formatPana(s.current_subsidy)}</div>
          </div>
          <div className="card">
            <div className="label">Issued Supply / 21M Cap</div>
            <div className="value">{formatPana(s.total_issued_supply)}</div>
          </div>
          <div className="card">
            <div className="label">Remaining Issuance</div>
            <div className="value">{formatPana(s.remaining_issuance)}</div>
          </div>
          <div className="card">
            <div className="label">Difficulty Bits / Hashrate</div>
            <div className="value">
              0x{s.current_bits.toString(16)} · {s.estimated_hashrate_hps} H/s
            </div>
          </div>
          <div className="card">
            <div className="label">Mempool / Peers</div>
            <div className="value">
              {s.mempool_tx_count} txs · {peers?.peer_count ?? 0} peers
            </div>
          </div>
        </div>
      )}

      {searchResult && (
        <div className="section">
          <div className="section-header">
            <h3>
              Inspection Result ({searchResult.kind}){" "}
              <span className="badge">{searchResult.data?.data_source || "node"}</span>
            </h3>
            <button className="secondary" onClick={() => setSearchResult(null)}>
              Clear
            </button>
          </div>
          <pre>{JSON.stringify(searchResult.data, null, 2)}</pre>
        </div>
      )}

      <div className="section">
        <div className="section-header">
          <h3>Latest Blocks</h3>
          <span className="badge green">consensus_node</span>
        </div>
        <table>
          <thead>
            <tr>
              <th>Height</th>
              <th>Block Hash</th>
              <th>Txs</th>
              <th>Subsidy</th>
              <th>Fees</th>
              <th>Nonce</th>
            </tr>
          </thead>
          <tbody>
            {blocks.map((b) => (
              <tr key={b.hash}>
                <td>#{b.height}</td>
                <td className="mono">{b.hash.slice(0, 20)}...</td>
                <td>{b.tx_count}</td>
                <td>{formatPana(b.subsidy)}</td>
                <td>{formatPana(b.total_fees)}</td>
                <td className="mono">{b.nonce}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="grid">
        <div className="section">
          <div className="section-header">
            <h3>Mempool ({mempool?.count ?? 0})</h3>
            <span className="badge">node_mempool</span>
          </div>
          <pre>{JSON.stringify(mempool?.entries ?? [], null, 2)}</pre>
        </div>
        <div className="section">
          <div className="section-header">
            <h3>Connected P2P Peers ({peers?.peer_count ?? 0})</h3>
            <span className="badge">p2p_network</span>
          </div>
          <pre>{JSON.stringify(peers?.peers ?? [], null, 2)}</pre>
        </div>
      </div>

      <div className="section">
        <div className="section-header">
          <h3>PANA AI Analyst & Security Monitor</h3>
          <div>
            <span className="badge amber" style={{ marginRight: "8px" }}>
              advisory_only · outside consensus
            </span>
            <button onClick={runAiInsights}>Run AI Telemetry Analysis</button>
          </div>
        </div>
        {aiReport && <pre>{JSON.stringify({ analyst: aiReport, security: aiAlerts }, null, 2)}</pre>}
      </div>
    </div>
  );
}

