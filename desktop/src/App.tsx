import { useState } from 'react';
import { invoke } from '@tauri-apps/api/core';

interface SyncStatusSummary {
  cursor: number;
  pendingUploads: number;
  pendingDeletes: number;
  indexedFiles: number;
  openConflicts: number;
  selectivePrefixes: string[];
}

interface SyncCycleReport {
  uploaded: number;
  deletedRemote: number;
  downloaded: number;
  deletedLocal: number;
  conflictsCreated: number;
  errors: string[];
  cursor: number;
}

interface ConflictRecord {
  id: number;
  objectId: string;
  backupRelPath: string;
  remoteStatus: string;
  changeSeq: number;
  detectedAt: number;
}

const inputStyle = {
  width: '100%',
  boxSizing: 'border-box' as const,
  background: '#0b0e14',
  color: '#f8fafc',
  border: '1px solid #232c42',
  borderRadius: 8,
  padding: '8px 10px',
  fontSize: 13,
};

const cardStyle = {
  background: '#111622',
  border: '1px solid #232c42',
  borderRadius: 12,
  padding: 16,
  marginBottom: 16,
};

export function App() {
  const [dbPath, setDbPath] = useState('vault-sync.sqlite');
  const [serverUrl, setServerUrl] = useState('http://127.0.0.1:8081');
  const [syncRoot, setSyncRoot] = useState('./vault-local');
  const [authMode, setAuthMode] = useState<'api-key' | 'bearer'>('api-key');
  const [credential, setCredential] = useState('');
  const [prefixInput, setPrefixInput] = useState('');
  const [uploadKey, setUploadKey] = useState('');
  const [uploadPath, setUploadPath] = useState('');
  const [status, setStatus] = useState<SyncStatusSummary | null>(null);
  const [conflicts, setConflicts] = useState<ConflictRecord[]>([]);
  const [lastReport, setLastReport] = useState<SyncCycleReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('Open your local SQLite store and configure your Vault server to sync.');

  async function refreshState() {
    const next = await invoke<SyncStatusSummary>('get_status');
    const cList = await invoke<ConflictRecord[]>('get_conflicts');
    setStatus(next);
    setConflicts(cList);
  }

  async function initAndConnect() {
    setBusy(true);
    try {
      const next = await invoke<SyncStatusSummary>('init_sync', { dbPath });
      await invoke('configure_sync', { serverUrl, syncRoot, authMode, credential });
      setStatus(next);
      setPrefixInput(next.selectivePrefixes.join(', '));
      setConflicts(await invoke<ConflictRecord[]>('get_conflicts'));
      setMessage('Connected sync store (credentials held in memory only).');
    } catch (err) {
      setMessage(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function runSync() {
    setBusy(true);
    try {
      await invoke('configure_sync', { serverUrl, syncRoot, authMode, credential });
      const rep = await invoke<SyncCycleReport>('sync_now');
      setLastReport(rep);
      await refreshState();
      setMessage(
        rep.errors.length === 0
          ? `Sync complete: ↑${rep.uploaded} ↓${rep.downloaded} ✕${rep.deletedLocal + rep.deletedRemote} conflicts=${rep.conflictsCreated}.`
          : `Sync finished with ${rep.errors.length} error(s): ${rep.errors[0]}`,
      );
    } catch (err) {
      setMessage(String(err));
    } finally {
      setBusy(false);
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

  async function queueUpload() {
    if (!uploadKey.trim() || !uploadPath.trim()) {
      setMessage('Enter both an object key (bucket/path) and a local file path.');
      return;
    }
    try {
      const idem = `desktop-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      await invoke<number>('queue_local_upload', {
        objectId: uploadKey.trim(),
        localPath: uploadPath.trim(),
        idempotencyKey: idem,
      });
      await refreshState();
      setUploadKey('');
      setUploadPath('');
      setMessage('Queued upload in local SQLite outbox.');
    } catch (err) {
      setMessage(String(err));
    }
  }

  return (
    <main style={{ maxWidth: 780, margin: '36px auto', padding: '0 24px', fontFamily: 'system-ui, sans-serif' }}>
      <h1 style={{ fontSize: 22, marginBottom: 4 }}>Vault Offline Sync</h1>
      <p style={{ fontSize: 13, color: '#94a3b8', marginBottom: 20 }}>
        Bidirectional HTTP sync worker backed by SQLite outbox, <code>X-Idempotency-Key</code> retries,
        and conflict-copy preservation.
      </p>

      <section style={cardStyle}>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 10 }}>
          <div>
            <label style={{ display: 'block', fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>Vault Server URL</label>
            <input value={serverUrl} onChange={(e) => setServerUrl(e.target.value)} style={inputStyle} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>Local Sync Folder</label>
            <input value={syncRoot} onChange={(e) => setSyncRoot(e.target.value)} style={inputStyle} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>Local SQLite Database</label>
            <input value={dbPath} onChange={(e) => setDbPath(e.target.value)} style={inputStyle} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>Auth Mode</label>
            <select
              value={authMode}
              onChange={(e) => setAuthMode(e.target.value === 'bearer' ? 'bearer' : 'api-key')}
              style={inputStyle}
            >
              <option value="api-key">API Key (X-API-Key)</option>
              <option value="bearer">Account JWT (Bearer)</option>
            </select>
          </div>
        </div>
        <label style={{ display: 'block', fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>
          Credential (memory only — never saved to SQLite)
        </label>
        <div style={{ display: 'flex', gap: 8 }}>
          <input
            type="password"
            value={credential}
            onChange={(e) => setCredential(e.target.value)}
            placeholder={authMode === 'bearer' ? 'Bearer JWT access token' : 'Vault API key'}
            style={inputStyle}
          />
          <button
            type="button"
            disabled={busy}
            onClick={() => void initAndConnect()}
            style={{ background: '#4f8cff', color: '#fff', border: 'none', borderRadius: 8, padding: '8px 16px', cursor: 'pointer', whiteSpace: 'nowrap' }}
          >
            Open &amp; Connect
          </button>
          <button
            type="button"
            disabled={busy || !status}
            onClick={() => void runSync()}
            style={{ background: '#10b981', color: '#fff', border: 'none', borderRadius: 8, padding: '8px 16px', cursor: 'pointer', whiteSpace: 'nowrap' }}
          >
            Sync Now
          </button>
        </div>
      </section>

      {status && (
        <>
          <section style={cardStyle}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 12, marginBottom: 16 }}>
              <div><div style={{ fontSize: 11, color: '#94a3b8' }}>Cursor</div><div style={{ fontSize: 18 }}>#{status.cursor}</div></div>
              <div><div style={{ fontSize: 11, color: '#94a3b8' }}>Pending PUTs</div><div style={{ fontSize: 18 }}>{status.pendingUploads}</div></div>
              <div><div style={{ fontSize: 11, color: '#94a3b8' }}>Pending DELs</div><div style={{ fontSize: 18 }}>{status.pendingDeletes}</div></div>
              <div><div style={{ fontSize: 11, color: '#94a3b8' }}>Indexed</div><div style={{ fontSize: 18 }}>{status.indexedFiles}</div></div>
              <div><div style={{ fontSize: 11, color: '#94a3b8' }}>Conflicts</div><div style={{ fontSize: 18 }}>{status.openConflicts}</div></div>
            </div>
            <label style={{ display: 'block', fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>
              Selective Folder Prefixes (comma-separated, blank = sync all)
            </label>
            <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
              <input
                value={prefixInput}
                onChange={(e) => setPrefixInput(e.target.value)}
                placeholder="team-a/, reports/"
                style={inputStyle}
              />
              <button
                type="button"
                onClick={() => void savePrefixes()}
                style={{ background: '#1e293b', color: '#e2e8f0', border: '1px solid #334155', borderRadius: 8, padding: '8px 14px', cursor: 'pointer' }}
              >
                Save
              </button>
            </div>
            <label style={{ display: 'block', fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>
              Queue Local File for Upload (Outbox)
            </label>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr auto', gap: 8 }}>
              <input
                value={uploadKey}
                onChange={(e) => setUploadKey(e.target.value)}
                placeholder="bucket/folder/file.txt"
                style={inputStyle}
              />
              <input
                value={uploadPath}
                onChange={(e) => setUploadPath(e.target.value)}
                placeholder="C:\\path\\to\\file.txt"
                style={inputStyle}
              />
              <button
                type="button"
                onClick={() => void queueUpload()}
                style={{ background: '#334155', color: '#f8fafc', border: 'none', borderRadius: 8, padding: '8px 14px', cursor: 'pointer' }}
              >
                Queue
              </button>
            </div>
          </section>

          {lastReport && (
            <section style={cardStyle}>
              <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>Last Sync Cycle</div>
              <div style={{ fontSize: 13 }}>
                Uploaded: {lastReport.uploaded} · Downloaded: {lastReport.downloaded} · Deleted local: {lastReport.deletedLocal} ·
                Deleted remote: {lastReport.deletedRemote} · Conflicts: {lastReport.conflictsCreated}
              </div>
            </section>
          )}

          {conflicts.length > 0 && (
            <section style={cardStyle}>
              <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>Preserved Conflict Copies</div>
              {conflicts.map((c) => (
                <div key={c.id} style={{ fontSize: 12, padding: '6px 0', borderTop: '1px solid #1e293b' }}>
                  <strong>{c.objectId}</strong> → saved offline edit as <code>{c.backupRelPath}</code> ({c.remoteStatus}, seq #{c.changeSeq})
                </div>
              ))}
            </section>
          )}
        </>
      )}

      <p style={{ fontSize: 12, color: '#cbd5e1' }}>{message}</p>
    </main>
  );
}
