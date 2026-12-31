import { useEffect, useState } from 'react';
import {
  Copy,
  Download,
  History,
  Link2,
  Lock,
  RotateCcw,
  Save,
  ShieldCheck,
  Tag,
  Trash2,
  X,
} from 'lucide-react';
import {
  type AuthConfig,
  type IssuedShareLink,
  type ObjectMetaItem,
  type ShareLinkSummary,
  vaultApi,
} from '../lib/api';
import { formatBytes, formatTime, shortHash } from '../lib/format';

interface ObjectDrawerProps {
  auth: AuthConfig;
  item: ObjectMetaItem;
  onClose: () => void;
  onUpdated: () => void;
  notify: (kind: 'ok' | 'err', msg: string) => void;
}

type DrawerTab = 'info' | 'versions' | 'shares' | 'worm';

export function ObjectDrawer({ auth, item, onClose, onUpdated, notify }: ObjectDrawerProps) {
  const [tab, setTab] = useState<DrawerTab>('info');
  const [versions, setVersions] = useState<ObjectMetaItem[]>([]);
  const [shares, setShares] = useState<ShareLinkSummary[]>([]);
  const [metaText, setMetaText] = useState<string>('{}');
  const [retentionUntil, setRetentionUntil] = useState<string>(
    item.retentionUntil ? item.retentionUntil.slice(0, 16) : '',
  );
  const [legalHold, setLegalHold] = useState<boolean>(item.legalHold);
  const [shareTtlHours, setShareTtlHours] = useState<string>('24');
  const [shareMaxDownloads, setShareMaxDownloads] = useState<string>('');
  const [sharePassword, setSharePassword] = useState<string>('');
  const [issuedShare, setIssuedShare] = useState<IssuedShareLink | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setLegalHold(item.legalHold);
    setRetentionUntil(item.retentionUntil ? item.retentionUntil.slice(0, 16) : '');
    try {
      setMetaText(item.customMetadata ? JSON.stringify(JSON.parse(item.customMetadata), null, 2) : '{}');
    } catch {
      setMetaText('{}');
    }
    setIssuedShare(null);
  }, [item]);

  useEffect(() => {
    if (tab === 'versions') {
      vaultApi
        .listVersions(auth, item.objectId)
        .then((res) => setVersions(res.versions))
        .catch((err) => notify('err', String(err.message ?? err)));
    } else if (tab === 'shares') {
      vaultApi
        .listShares(auth, item.objectId)
        .then(setShares)
        .catch((err) => notify('err', String(err.message ?? err)));
    }
  }, [tab, auth, item.objectId, notify]);

  async function handleDownload() {
    setBusy(true);
    try {
      const { blob } = await vaultApi.downloadObjectBlob(auth, item.objectId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = item.objectId.split('/').pop() || 'download';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Download failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveMetadata() {
    setBusy(true);
    try {
      const parsed = JSON.parse(metaText) as Record<string, string>;
      await vaultApi.updateMetadata(auth, item.objectId, parsed);
      notify('ok', 'Custom metadata saved.');
      onUpdated();
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Invalid JSON metadata');
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveWorm() {
    setBusy(true);
    try {
      const iso = retentionUntil ? new Date(retentionUntil).toISOString() : undefined;
      await vaultApi.updateRetention(auth, item.objectId, {
        retentionUntil: iso,
        legalHold,
      });
      notify('ok', 'WORM retention settings updated.');
      onUpdated();
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Failed to update retention');
    } finally {
      setBusy(false);
    }
  }

  async function handleRestore(version: number) {
    setBusy(true);
    try {
      await vaultApi.restoreVersion(auth, item.objectId, version);
      notify('ok', `Restored version v${version} as latest active version.`);
      const res = await vaultApi.listVersions(auth, item.objectId);
      setVersions(res.versions);
      onUpdated();
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Restore failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateShare() {
    setBusy(true);
    try {
      const ttlSeconds = Math.max(60, Math.round(Number(shareTtlHours || '24') * 3600));
      const maxDownloads = shareMaxDownloads.trim() ? Number(shareMaxDownloads) : null;
      const created = await vaultApi.createShare(auth, {
        objectId: item.objectId,
        ttlSeconds,
        maxDownloads,
        allowDownload: true,
        password: sharePassword.trim() || undefined,
      });
      setIssuedShare(created);
      setSharePassword('');
      setShares(await vaultApi.listShares(auth, item.objectId));
      notify('ok', 'Share link created. Copy it now — the raw token is shown once.');
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Share link creation failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeShare(id: string) {
    setBusy(true);
    try {
      await vaultApi.revokeShare(auth, id);
      setShares(await vaultApi.listShares(auth, item.objectId));
      notify('ok', 'Share link revoked.');
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Revoke failed');
    } finally {
      setBusy(false);
    }
  }

  const tabs: Array<{ id: DrawerTab; label: string; icon: typeof Tag }> = [
    { id: 'info', label: 'Details', icon: Tag },
    { id: 'versions', label: 'Versions', icon: History },
    { id: 'shares', label: 'Share', icon: Link2 },
    { id: 'worm', label: 'WORM', icon: Lock },
  ];

  const shareOrigin = auth.baseUrl.trim().replace(/\/+$/, '') || window.location.origin;

  return (
    <aside className="fixed inset-y-0 right-0 z-40 flex w-full max-w-md flex-col border-l border-borderSubtle bg-panel shadow-2xl">
      <div className="flex items-start justify-between border-b border-borderSubtle px-5 py-4">
        <div className="min-w-0">
          <p className="truncate text-sm font-semibold text-white">{item.objectId}</p>
          <p className="mt-0.5 text-xs text-slate-400">
            v{item.version} · {formatBytes(item.sizeBytes)} · {item.durabilityTier}
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded-md p-1.5 text-slate-400 hover:bg-card hover:text-white"
          aria-label="Close inspector"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex gap-1 border-b border-borderSubtle px-4 pt-2">
        {tabs.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`flex items-center gap-1.5 rounded-t-md border-b-2 px-3 py-2 text-xs font-medium transition ${
              tab === id
                ? 'border-accent text-accent'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </button>
        ))}
      </div>

      <div className="vault-scroll flex-1 overflow-y-auto p-5 text-sm">
        {tab === 'info' && (
          <div className="space-y-4">
            <div className="flex gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={handleDownload}
                className="flex flex-1 items-center justify-center gap-2 rounded-lg bg-accent px-3 py-2 text-xs font-medium text-white hover:bg-accentHover disabled:opacity-50"
              >
                <Download className="h-3.5 w-3.5" /> Download
              </button>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(item.objectId);
                  notify('ok', 'Object key copied.');
                }}
                className="flex items-center gap-1.5 rounded-lg border border-borderSubtle bg-card px-3 py-2 text-xs text-slate-200 hover:bg-slate-800"
              >
                <Copy className="h-3.5 w-3.5" /> Copy Key
              </button>
            </div>

            <dl className="divide-y divide-borderSubtle rounded-lg border border-borderSubtle bg-card/60 text-xs">
              <div className="flex justify-between px-3 py-2.5">
                <dt className="text-slate-400">SHA-256</dt>
                <dd className="font-mono text-slate-200" title={item.checksum}>
                  {shortHash(item.checksum)}
                </dd>
              </div>
              <div className="flex justify-between px-3 py-2.5">
                <dt className="text-slate-400">Content-Type</dt>
                <dd className="text-slate-200">{item.contentType}</dd>
              </div>
              <div className="flex justify-between px-3 py-2.5">
                <dt className="text-slate-400">Created</dt>
                <dd className="text-slate-200">{formatTime(item.createdAt)}</dd>
              </div>
              <div className="flex justify-between px-3 py-2.5">
                <dt className="text-slate-400">Legal Hold</dt>
                <dd className={item.legalHold ? 'font-medium text-amber-400' : 'text-slate-300'}>
                  {item.legalHold ? 'ACTIVE' : 'Off'}
                </dd>
              </div>
            </dl>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">
                Custom Metadata (JSON key/value)
              </label>
              <textarea
                rows={5}
                value={metaText}
                onChange={(e) => setMetaText(e.target.value)}
                className="w-full rounded-lg border border-borderSubtle bg-obsidian p-2.5 font-mono text-xs text-slate-100 focus:border-accent focus:outline-none"
              />
              <button
                type="button"
                disabled={busy}
                onClick={handleSaveMetadata}
                className="mt-2 inline-flex items-center gap-1.5 rounded-lg border border-borderSubtle bg-card px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-800 disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" /> Save Metadata
              </button>
            </div>
          </div>
        )}

        {tab === 'versions' && (
          <div className="space-y-2.5">
            {versions.length === 0 && (
              <p className="text-xs text-slate-400">No version records found.</p>
            )}
            {versions.map((v) => (
              <div
                key={`${v.objectId}-${v.version}`}
                className="flex items-center justify-between rounded-lg border border-borderSubtle bg-card/70 p-3 text-xs"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-white">v{v.version}</span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                        v.status === 'ACTIVE'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      {v.status}
                    </span>
                  </div>
                  <p className="mt-1 text-slate-400">
                    {formatBytes(v.sizeBytes)} · {formatTime(v.createdAt)}
                  </p>
                </div>
                {v.status === 'ACTIVE' && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleRestore(v.version)}
                    className="inline-flex items-center gap-1 rounded-md border border-borderSubtle bg-obsidian px-2.5 py-1.5 text-xs text-slate-200 hover:border-accent hover:text-accent disabled:opacity-50"
                  >
                    <RotateCcw className="h-3 w-3" /> Restore
                  </button>
                )}
              </div>
            ))}
          </div>
        )}

        {tab === 'shares' && (
          <div className="space-y-4">
            <div className="space-y-2.5 rounded-lg border border-borderSubtle bg-card/60 p-3.5 text-xs">
              <p className="font-medium text-white">Create Expiring Share Link</p>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="mb-1 block text-slate-400">TTL (hours)</label>
                  <input
                    type="number"
                    min={1}
                    value={shareTtlHours}
                    onChange={(e) => setShareTtlHours(e.target.value)}
                    className="w-full rounded-md border border-borderSubtle bg-obsidian px-2 py-1.5 text-slate-100"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-400">Max downloads</label>
                  <input
                    type="number"
                    min={1}
                    placeholder="Unlimited"
                    value={shareMaxDownloads}
                    onChange={(e) => setShareMaxDownloads(e.target.value)}
                    className="w-full rounded-md border border-borderSubtle bg-obsidian px-2 py-1.5 text-slate-100"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Optional password</label>
                <input
                  type="password"
                  placeholder="Leave blank for link-only access"
                  value={sharePassword}
                  onChange={(e) => setSharePassword(e.target.value)}
                  className="w-full rounded-md border border-borderSubtle bg-obsidian px-2 py-1.5 text-slate-100"
                />
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={handleCreateShare}
                className="w-full rounded-lg bg-accent px-3 py-2 font-medium text-white hover:bg-accentHover disabled:opacity-50"
              >
                Generate One-Time Share URL
              </button>
            </div>

            {issuedShare && (
              <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs">
                <p className="font-medium text-emerald-300">Share URL (shown once)</p>
                <div className="mt-1.5 flex items-center gap-2">
                  <code className="flex-1 truncate rounded bg-obsidian px-2 py-1.5 text-emerald-100">
                    {`${shareOrigin}${issuedShare.sharePath}`}
                  </code>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(`${shareOrigin}${issuedShare.sharePath}`);
                      notify('ok', 'Share URL copied.');
                    }}
                    className="rounded bg-emerald-600 px-2.5 py-1.5 text-white hover:bg-emerald-500"
                  >
                    Copy
                  </button>
                </div>
              </div>
            )}

            <div className="space-y-2">
              {shares.map((s) => (
                <div
                  key={s.id}
                  className="flex items-center justify-between rounded-lg border border-borderSubtle bg-card/60 p-3 text-xs"
                >
                  <div>
                    <p className="text-slate-200">
                      {s.downloadCount}/{s.maxDownloads ?? '∞'} downloads ·{' '}
                      {s.passwordProtected ? 'Password' : 'Open'}
                    </p>
                    <p className="mt-0.5 text-slate-400">
                      Expires {formatTime(s.expiresAt)}{' '}
                      {s.revokedAt ? '· REVOKED' : ''}
                    </p>
                  </div>
                  {!s.revokedAt && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleRevokeShare(s.id)}
                      className="rounded-md p-1.5 text-rose-400 hover:bg-rose-500/15"
                      title="Revoke share link"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === 'worm' && (
          <div className="space-y-4 text-xs">
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-amber-200">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" />
              <p>
                Objects under active retention or legal hold reject deletes and overwrites with
                HTTP 403 and are cryptographically bound via metadata HMAC v2.
              </p>
            </div>
            <div>
              <label className="mb-1.5 block text-slate-300">Retain Until (UTC/local)</label>
              <input
                type="datetime-local"
                value={retentionUntil}
                onChange={(e) => setRetentionUntil(e.target.value)}
                className="w-full rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
              />
            </div>
            <label className="flex items-center gap-2.5 rounded-lg border border-borderSubtle bg-card/60 p-3 text-slate-200">
              <input
                type="checkbox"
                checked={legalHold}
                onChange={(e) => setLegalHold(e.target.checked)}
                className="h-4 w-4 rounded border-borderSubtle bg-obsidian accent-amber-500"
              />
              Enable Legal Hold (indefinite lock until released)
            </label>
            <button
              type="button"
              disabled={busy}
              onClick={handleSaveWorm}
              className="w-full rounded-lg bg-accent px-3 py-2 font-medium text-white hover:bg-accentHover disabled:opacity-50"
            >
              Update Retention Policy
            </button>
          </div>
        )}
      </div>
    </aside>
  );
}
