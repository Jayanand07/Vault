import { useState } from 'react';
import { invoke } from '@tauri-apps/api/core';

interface SyncStatusSummary {
  cursor: number;
  pendingUploads: number;
  pendingDeletes: number;
  indexedFiles: number;
  selectivePrefixes: string[];
}

export function App() {
  const [dbPath, setDbPath] = useState('vault-sync.sqlite');
  const [prefixInput, setPrefixInput] = useState('');
  const [status, setStatus] = useState<SyncStatusSummary | null>(null);
  const [message, setMessage] = useState('Initialize your local SQLite outbox to begin offline sync.');

  async function initStore() {
    try {
      const next = await invoke<SyncStatusSummary>('init_sync', { dbPath });
      setStatus(next);
      setPrefixInput(next.selectivePrefixes.join(', '));
      setMessage('SQLite outbox initialized.');
    } catch (err) {
      setMessage(String(err));
    }
  }

  async function savePrefixes() {
    try {
      const prefixes = prefixInput
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
      const next = await invoke<SyncStatusSummary>('set_selective_folders', { prefixes });
      setStatus(next);
      setMessage('Selective folder prefixes updated.');
    } catch (err) {
      setMessage(String(err));
    }
  }

  return (
    <main style={{ maxWidth: 680, margin: '48px auto', padding: '0 24px' }}>
      <h1 style={{ fontSize: 22, marginBottom: 4 }}>Vault Offline Sync</h1>
      <p style={{ fontSize: 13, color: '#94a3b8', marginBottom: 24 }}>
        SQLite outbox + monotonic <code>/api/v1/sync/changes</code> delta engine with conflict-copy protection.
      </p>

      <section style={{ background: '#111622', border: '1px solid #232c42', borderRadius: 12, padding: 16, marginBottom: 16 }}>
        <label style={{ display: 'block', fontSize: 12, color: '#94a3b8', marginBottom: 6 }}>Local Sync Database</label>
        <div style={{ display: 'flex', gap: 8 }}>
          <input
            value={dbPath}
            onChange={(e) => setDbPath(e.target.value)}
            style={{ flex: 1, background: '#0b0e14', color: '#f8fafc', border: '1px solid #232c42', borderRadius: 8, padding: '8px 10px' }}
          />
          <button
            type="button"
            onClick={() => void initStore()}
            style={{ background: '#4f8cff', color: '#fff', border: 'none', borderRadius: 8, padding: '8px 14px', cursor: 'pointer' }}
          >
            Open Store
          </button>
        </div>
      </section>

      {status && (
        <section style={{ background: '#111622', border: '1px solid #232c42', borderRadius: 12, padding: 16, marginBottom: 16 }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 12, marginBottom: 16 }}>
            <div><div style={{ fontSize: 11, color: '#94a3b8' }}>Cursor</div><div style={{ fontSize: 18 }}>#{status.cursor}</div></div>
            <div><div style={{ fontSize: 11, color: '#94a3b8' }}>Pending PUTs</div><div style={{ fontSize: 18 }}>{status.pendingUploads}</div></div>
            <div><div style={{ fontSize: 11, color: '#94a3b8' }}>Pending DELs</div><div style={{ fontSize: 18 }}>{status.pendingDeletes}</div></div>
            <div><div style={{ fontSize: 11, color: '#94a3b8' }}>Indexed</div><div style={{ fontSize: 18 }}>{status.indexedFiles}</div></div>
          </div>
          <label style={{ display: 'block', fontSize: 12, color: '#94a3b8', marginBottom: 6 }}>
            Selective Folder Prefixes (comma-separated, blank = sync all)
          </label>
          <div style={{ display: 'flex', gap: 8 }}>
            <input
              value={prefixInput}
              onChange={(e) => setPrefixInput(e.target.value)}
              placeholder="finance/, reports/"
              style={{ flex: 1, background: '#0b0e14', color: '#f8fafc', border: '1px solid #232c42', borderRadius: 8, padding: '8px 10px' }}
            />
            <button
              type="button"
              onClick={() => void savePrefixes()}
              style={{ background: '#1e293b', color: '#e2e8f0', border: '1px solid #334155', borderRadius: 8, padding: '8px 14px', cursor: 'pointer' }}
            >
              Save
            </button>
          </div>
        </section>
      )}

      <p style={{ fontSize: 12, color: '#cbd5e1' }}>{message}</p>
    </main>
  );
}
