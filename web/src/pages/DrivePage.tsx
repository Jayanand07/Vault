import { useCallback, useEffect, useRef, useState } from 'react';
import {
  FileText,
  Folder,
  FolderPlus,
  History,
  Lock,
  RefreshCw,
  RotateCcw,
  Search,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  type AuthConfig,
  type BucketSummary,
  type ObjectMetaItem,
  type SyncChangeItem,
  vaultApi,
} from '../lib/api';
import {
  fileNameFromKey,
  formatBytes,
  formatTime,
  randomIdempotencyKey,
} from '../lib/format';
import { ObjectDrawer } from '../components/ObjectDrawer';

interface DrivePageProps {
  auth: AuthConfig;
  notify: (kind: 'ok' | 'err', msg: string) => void;
}

export function DrivePage({ auth, notify }: DrivePageProps) {
  const [view, setView] = useState<'files' | 'activity'>('files');
  const [buckets, setBuckets] = useState<BucketSummary[]>([]);
  const [activeBucket, setActiveBucket] = useState<string>('');
  const [newBucketName, setNewBucketName] = useState('');
  const [subPrefix, setSubPrefix] = useState('');
  const [query, setQuery] = useState('');
  const [items, setItems] = useState<ObjectMetaItem[]>([]);
  const [changes, setChanges] = useState<SyncChangeItem[]>([]);
  const [selected, setSelected] = useState<ObjectMetaItem | null>(null);
  const [durability, setDurability] = useState('STANDARD');
  const [loading, setLoading] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const loadBuckets = useCallback(async () => {
    try {
      const list = await vaultApi.listBuckets(auth);
      setBuckets(list);
      setActiveBucket((prev) => (prev && list.some((b) => b.name === prev) ? prev : list[0]?.name ?? ''));
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Failed loading buckets');
    }
  }, [auth, notify]);

  const effectivePrefix = activeBucket
    ? `${activeBucket}/${subPrefix.trim().replace(/^\/+/, '')}`
    : '';

  const loadFiles = useCallback(async () => {
    if (!activeBucket) {
      setItems([]);
      return;
    }
    setLoading(true);
    try {
      const res = await vaultApi.searchObjects(auth, query, effectivePrefix, 150);
      setItems(res.results);
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Failed loading objects');
    } finally {
      setLoading(false);
    }
  }, [auth, activeBucket, query, effectivePrefix, notify]);

  const loadChanges = useCallback(async () => {
    setLoading(true);
    try {
      const res = await vaultApi.syncChanges(auth, 0, 100);
      setChanges([...res.changes].reverse());
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Failed loading sync feed');
    } finally {
      setLoading(false);
    }
  }, [auth, notify]);

  useEffect(() => {
    void loadBuckets();
  }, [loadBuckets]);

  useEffect(() => {
    if (view === 'files') {
      void loadFiles();
    } else {
      void loadChanges();
    }
  }, [view, loadFiles, loadChanges]);

  async function handleCreateBucket(e: React.FormEvent) {
    e.preventDefault();
    const cleaned = newBucketName.trim().toLowerCase();
    if (!cleaned) return;
    try {
      await vaultApi.createBucket(auth, cleaned);
      setNewBucketName('');
      await loadBuckets();
      setActiveBucket(cleaned);
      notify('ok', `Bucket "${cleaned}" ready.`);
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Failed creating bucket');
    }
  }

  async function uploadFiles(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return;
    if (!activeBucket) {
      notify('err', 'Create or select a bucket before uploading.');
      return;
    }
    setLoading(true);
    try {
      for (const file of Array.from(fileList)) {
        const cleanSub = subPrefix.trim().replace(/^\/+/, '');
        const folder = cleanSub && !cleanSub.endsWith('/') ? `${cleanSub}/` : cleanSub;
        const objectKey = `${activeBucket}/${folder}${file.name}`;
        await vaultApi.uploadObject(auth, objectKey, file, durability, randomIdempotencyKey());
        notify('ok', `Uploaded ${objectKey}`);
      }
      await loadFiles();
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setLoading(false);
    }
  }

  async function handleDelete(item: ObjectMetaItem) {
    if (!window.confirm(`Delete "${item.objectId}"?`)) return;
    try {
      await vaultApi.deleteObject(auth, item.objectId);
      notify('ok', `Deleted ${item.objectId}`);
      if (selected?.objectId === item.objectId) setSelected(null);
      await loadFiles();
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Delete failed');
    }
  }

  async function handleRestoreChange(ch: SyncChangeItem) {
    try {
      await vaultApi.restoreVersion(auth, ch.objectId, ch.version);
      notify('ok', `Restored ${ch.objectId} v${ch.version}`);
      await loadChanges();
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Restore failed');
    }
  }

  const totalBytes = items.reduce((acc, i) => acc + (i.sizeBytes || 0), 0);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Drive Workspace</h1>
          <p className="text-xs text-slate-400">
            {activeBucket ? `Bucket: ${activeBucket}` : 'Select or create a bucket'} · {items.length} objects · {formatBytes(totalBytes)}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex rounded-lg border border-borderSubtle bg-panel p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setView('files')}
              className={`rounded-md px-3 py-1.5 font-medium transition ${
                view === 'files' ? 'bg-card text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Files
            </button>
            <button
              type="button"
              onClick={() => setView('activity')}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition ${
                view === 'activity' ? 'bg-card text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <History className="h-3.5 w-3.5" /> Trash &amp; Sync Feed
            </button>
          </div>
          <select
            value={durability}
            onChange={(e) => setDurability(e.target.value)}
            className="rounded-lg border border-borderSubtle bg-panel px-2.5 py-2 text-xs text-slate-200"
            aria-label="Durability tier"
          >
            <option value="STANDARD">STANDARD (N=3, W=2)</option>
            <option value="CRITICAL">CRITICAL (N=5, W=3)</option>
            <option value="TEMPORARY">TEMPORARY (N=1, W=1)</option>
          </select>
          <input
            ref={fileInputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => void uploadFiles(e.target.files)}
          />
          <button
            type="button"
            disabled={!activeBucket}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-2 rounded-lg bg-accent px-3.5 py-2 text-xs font-medium text-white hover:bg-accentHover disabled:opacity-50"
          >
            <Upload className="h-3.5 w-3.5" /> Upload
          </button>
        </div>
      </div>

      {/* Bucket Selector Bar */}
      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-borderSubtle bg-panel p-3 text-xs">
        <span className="font-medium text-slate-400">Your Buckets:</span>
        {buckets.map((b) => (
          <button
            key={b.name}
            type="button"
            onClick={() => {
              setActiveBucket(b.name);
              setSubPrefix('');
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-medium transition ${
              activeBucket === b.name
                ? 'border-accent bg-accent/15 text-accent'
                : 'border-borderSubtle bg-card text-slate-300 hover:text-white'
            }`}
          >
            <Folder className="h-3.5 w-3.5" /> {b.name}
          </button>
        ))}
        <form onSubmit={(e) => void handleCreateBucket(e)} className="ml-auto flex gap-1.5">
          <input
            value={newBucketName}
            onChange={(e) => setNewBucketName(e.target.value)}
            placeholder="new-bucket-name"
            className="w-40 rounded-lg border border-borderSubtle bg-obsidian px-2.5 py-1.5 text-slate-100 placeholder:text-slate-500"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1 rounded-lg border border-borderSubtle bg-card px-2.5 py-1.5 font-medium text-slate-200 hover:border-accent hover:text-accent"
          >
            <FolderPlus className="h-3.5 w-3.5" /> Create
          </button>
        </form>
      </div>

      {view === 'files' && (
        <>
          <div className="flex flex-wrap gap-2">
            <div className="relative flex-1 min-w-[220px]">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={activeBucket ? `Search inside ${activeBucket}/…` : 'Select a bucket first'}
                className="w-full rounded-lg border border-borderSubtle bg-panel py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-accent focus:outline-none"
              />
            </div>
            <div className="relative w-56">
              <Folder className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <input
                type="text"
                value={subPrefix}
                onChange={(e) => setSubPrefix(e.target.value)}
                placeholder="Subfolder (e.g. invoices/)"
                className="w-full rounded-lg border border-borderSubtle bg-panel py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-accent focus:outline-none"
              />
            </div>
            <button
              type="button"
              onClick={() => void loadFiles()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-borderSubtle bg-panel px-3 py-2 text-xs text-slate-200 hover:bg-card"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
            </button>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              void uploadFiles(e.dataTransfer.files);
            }}
            className={`rounded-xl border transition ${
              dragOver ? 'border-accent bg-accent/10' : 'border-borderSubtle bg-panel'
            }`}
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-borderSubtle text-slate-400">
                  <tr>
                    <th className="px-4 py-3 font-medium">Name / Key</th>
                    <th className="px-4 py-3 font-medium">Version</th>
                    <th className="px-4 py-3 font-medium">Size</th>
                    <th className="px-4 py-3 font-medium">Tier</th>
                    <th className="px-4 py-3 font-medium">Updated</th>
                    <th className="px-4 py-3 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderSubtle/70">
                  {items.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-14 text-center text-slate-400">
                        {activeBucket
                          ? `Bucket "${activeBucket}" is empty. Drag & drop files here to upload.`
                          : 'Create your first bucket above to start uploading files.'}
                      </td>
                    </tr>
                  )}
                  {items.map((item) => (
                    <tr
                      key={item.objectId}
                      onClick={() => setSelected(item)}
                      className="cursor-pointer transition hover:bg-card/80"
                    >
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2.5">
                          <FileText className="h-4 w-4 shrink-0 text-accent" />
                          <div className="min-w-0">
                            <p className="truncate font-medium text-slate-100">
                              {fileNameFromKey(item.objectId)}
                            </p>
                            <p className="truncate text-[11px] text-slate-500">{item.objectId}</p>
                          </div>
                          {item.legalHold && (
                            <span title="Legal Hold Active">
                              <Lock className="h-3.5 w-3.5 text-amber-400" />
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300">v{item.version}</td>
                      <td className="px-4 py-3 text-slate-300">{formatBytes(item.sizeBytes)}</td>
                      <td className="px-4 py-3">
                        <span className="rounded bg-card px-2 py-0.5 text-[10px] font-medium text-slate-300">
                          {item.durabilityTier}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-slate-400">{formatTime(item.createdAt)}</td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleDelete(item);
                          }}
                          className="rounded-md p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-400"
                          title="Delete object"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {view === 'activity' && (
        <div className="rounded-xl border border-borderSubtle bg-panel">
          <div className="flex items-center justify-between border-b border-borderSubtle px-4 py-3">
            <p className="text-xs font-medium text-slate-300">
              Your Sync Delta Feed (<code>/api/v1/sync/changes</code>)
            </p>
            <button
              type="button"
              onClick={() => void loadChanges()}
              className="inline-flex items-center gap-1 text-xs text-accent hover:text-accentHover"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Reload
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-borderSubtle text-slate-400">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Seq</th>
                  <th className="px-4 py-2.5 font-medium">Object</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium">Size</th>
                  <th className="px-4 py-2.5 font-medium">Time</th>
                  <th className="px-4 py-2.5 text-right font-medium">Restore</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle/70">
                {changes.length === 0 && (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                      No sync changes recorded for your buckets yet.
                    </td>
                  </tr>
                )}
                {changes.map((ch) => (
                  <tr key={`${ch.changeSeq}-${ch.objectId}-${ch.version}`}>
                    <td className="px-4 py-2.5 font-mono text-slate-400">#{ch.changeSeq}</td>
                    <td className="px-4 py-2.5 text-slate-100">
                      {ch.objectId} <span className="text-slate-500">v{ch.version}</span>
                    </td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                          ch.status === 'ACTIVE'
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-rose-500/15 text-rose-300'
                        }`}
                      >
                        {ch.status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-300">{formatBytes(ch.sizeBytes)}</td>
                    <td className="px-4 py-2.5 text-slate-400">{formatTime(ch.createdAt)}</td>
                    <td className="px-4 py-2.5 text-right">
                      {ch.status === 'ACTIVE' && (
                        <button
                          type="button"
                          onClick={() => void handleRestoreChange(ch)}
                          className="inline-flex items-center gap-1 rounded border border-borderSubtle bg-card px-2 py-1 text-slate-200 hover:border-accent hover:text-accent"
                        >
                          <RotateCcw className="h-3 w-3" /> Restore
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {selected && (
        <ObjectDrawer
          auth={auth}
          item={selected}
          onClose={() => setSelected(null)}
          onUpdated={() => void loadFiles()}
          notify={notify}
        />
      )}
    </div>
  );
}
