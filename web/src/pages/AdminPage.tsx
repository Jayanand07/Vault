import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Building2,
  HardDrive,
  KeyRound,
  Plus,
  RefreshCw,
  ScrollText,
  Shield,
  Trash2,
} from 'lucide-react';
import {
  type ApiKeySummary,
  type AuditEventItem,
  type AuthConfig,
  type ClusterStatus,
  type LifecycleRule,
  type S3CredentialSummary,
  type TenantItem,
  vaultApi,
} from '../lib/api';
import { formatBytes, formatTime } from '../lib/format';

interface AdminPageProps {
  auth: AuthConfig;
  notify: (kind: 'ok' | 'err', msg: string) => void;
}

type AdminTab = 'cluster' | 'tenants' | 'credentials' | 'lifecycle' | 'audit';

export function AdminPage({ auth, notify }: AdminPageProps) {
  const [tab, setTab] = useState<AdminTab>('cluster');
  const [cluster, setCluster] = useState<ClusterStatus | null>(null);
  const [tenants, setTenants] = useState<TenantItem[]>([]);
  const [keys, setKeys] = useState<ApiKeySummary[]>([]);
  const [s3Creds, setS3Creds] = useState<S3CredentialSummary[]>([]);
  const [audit, setAudit] = useState<AuditEventItem[]>([]);
  const [lifecycleRules, setLifecycleRules] = useState<LifecycleRule[]>([]);
  const [secretBanner, setSecretBanner] = useState<{ label: string; value: string } | null>(null);

  const [tenantSlug, setTenantSlug] = useState('');
  const [tenantName, setTenantName] = useState('');
  const [tenantTier, setTenantTier] = useState('pro');
  const [keyName, setKeyName] = useState('');
  const [keyScopes, setKeyScopes] = useState('read,write');
  const [bucketName, setBucketName] = useState('default');
  const [softDeleteDays, setSoftDeleteDays] = useState('30');
  const [lcPrefix, setLcPrefix] = useState('');
  const [lcDays, setLcDays] = useState('30');

  const refresh = useCallback(async () => {
    if (!auth.credential.trim()) return;
    try {
      if (tab === 'cluster') {
        setCluster(await vaultApi.clusterStatus(auth));
      } else if (tab === 'tenants') {
        setTenants(await vaultApi.listTenants(auth));
      } else if (tab === 'credentials') {
        const [k, s] = await Promise.all([vaultApi.listKeys(auth), vaultApi.listS3Creds(auth)]);
        setKeys(k);
        setS3Creds(s);
      } else if (tab === 'lifecycle') {
        setLifecycleRules(await vaultApi.listLifecycle(auth, bucketName));
      } else if (tab === 'audit') {
        const res = await vaultApi.listAuditEvents(auth, 100);
        setAudit(res.events);
      }
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Admin request failed');
    }
  }, [auth, tab, bucketName, notify]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function handleCreateTenant() {
    try {
      await vaultApi.createTenant(auth, {
        slug: tenantSlug.trim(),
        name: tenantName.trim(),
        planTier: tenantTier,
      });
      setTenantSlug('');
      setTenantName('');
      notify('ok', 'Tenant registered.');
      await refresh();
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Failed creating tenant');
    }
  }

  async function handleCreateApiKey() {
    try {
      const scopes = keyScopes
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const issued = await vaultApi.createKey(auth, keyName.trim() || 'web-key', scopes);
      setKeyName('');
      setSecretBanner({ label: `API Key "${issued.name}" (shown once)`, value: issued.key });
      await refresh();
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Failed issuing API key');
    }
  }

  async function handleCreateS3Cred() {
    try {
      const scopes = keyScopes
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const issued = await vaultApi.createS3Cred(auth, keyName.trim() || 's3-client', scopes);
      setKeyName('');
      setSecretBanner({
        label: `S3 Credential ${issued.accessKeyId} (secret shown once)`,
        value: `accessKeyId=${issued.accessKeyId}\nsecretAccessKey=${issued.secretAccessKey}`,
      });
      await refresh();
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Failed issuing S3 credential');
    }
  }

  async function handleSaveSoftDelete() {
    try {
      await vaultApi.setSoftDelete(auth, bucketName.trim(), Number(softDeleteDays || '0'));
      notify('ok', `Updated soft-delete retention for bucket "${bucketName}".`);
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Failed updating soft-delete');
    }
  }

  async function handleAddLifecycle() {
    try {
      await vaultApi.createLifecycle(auth, bucketName.trim(), {
        prefix: lcPrefix.trim(),
        expireAfterDays: Number(lcDays || '30'),
      });
      setLcPrefix('');
      notify('ok', 'Lifecycle rule added.');
      await refresh();
    } catch (err: unknown) {
      notify('err', err instanceof Error ? err.message : 'Failed adding lifecycle rule');
    }
  }

  const tabs: Array<{ id: AdminTab; label: string; icon: typeof Activity }> = [
    { id: 'cluster', label: 'Cluster & SSD', icon: HardDrive },
    { id: 'tenants', label: 'Tenants', icon: Building2 },
    { id: 'credentials', label: 'Keys & S3', icon: KeyRound },
    { id: 'lifecycle', label: 'Trash & Lifecycle', icon: Shield },
    { id: 'audit', label: 'Audit Log', icon: ScrollText },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Operations &amp; Admin Console</h1>
          <p className="text-xs text-slate-400">Requires an admin-scoped API key or Bearer JWT.</p>
        </div>
        <button
          type="button"
          onClick={() => void refresh()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-borderSubtle bg-panel px-3 py-2 text-xs text-slate-200 hover:bg-card"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Refresh
        </button>
      </div>

      <div className="flex flex-wrap gap-1.5 border-b border-borderSubtle pb-2">
        {tabs.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              tab === id
                ? 'bg-accent text-white'
                : 'text-slate-400 hover:bg-panel hover:text-slate-100'
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </button>
        ))}
      </div>

      {secretBanner && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-amber-300">{secretBanner.label}</span>
            <button
              type="button"
              onClick={() => setSecretBanner(null)}
              className="text-slate-300 hover:text-white"
            >
              Dismiss
            </button>
          </div>
          <pre className="mt-2 overflow-x-auto rounded bg-obsidian p-2.5 font-mono text-amber-100">
            {secretBanner.value}
          </pre>
        </div>
      )}

      {tab === 'cluster' && cluster && (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="rounded-xl border border-borderSubtle bg-panel p-4">
              <p className="text-xs text-slate-400">Quorum Health</p>
              <p
                className={`mt-1 text-lg font-semibold ${
                  cluster.quorumSatisfied ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {cluster.quorumSatisfied ? 'Satisfied' : 'Degraded'} ({cluster.activeNodeCount}/
                {cluster.totalNodeCount})
              </p>
            </div>
            <div className="rounded-xl border border-borderSubtle bg-panel p-4">
              <p className="text-xs text-slate-400">Current Leader</p>
              <p className="mt-1 truncate text-sm font-semibold text-white">
                {cluster.leaderAddress}
              </p>
            </div>
            <div className="rounded-xl border border-borderSubtle bg-panel p-4">
              <p className="text-xs text-slate-400">Raft / Lease Term</p>
              <p className="mt-1 text-lg font-semibold text-accent">Term {cluster.term}</p>
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-3">
            {cluster.nodes.map((node) => {
              const hasDisk =
                typeof node.diskTotalBytes === 'number' &&
                node.diskTotalBytes > 0 &&
                typeof node.diskUsableBytes === 'number';
              const used = hasDisk ? node.diskTotalBytes! - node.diskUsableBytes! : 0;
              const pct = hasDisk ? Math.round((used / node.diskTotalBytes!) * 100) : 0;
              return (
                <div
                  key={node.nodeId}
                  className="rounded-xl border border-borderSubtle bg-panel p-4 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">{node.address}</span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                        node.status === 'UP'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      {node.status}
                    </span>
                  </div>
                  <p className="mt-1 font-mono text-[11px] text-slate-500">
                    {node.nodeId.slice(0, 12)}… {node.isLeader ? '· LEADER' : ''}
                  </p>
                  {hasDisk && (
                    <div className="mt-3">
                      <div className="flex justify-between text-[11px] text-slate-400">
                        <span>SSD Usage</span>
                        <span>
                          {formatBytes(used)} / {formatBytes(node.diskTotalBytes)} ({pct}%)
                        </span>
                      </div>
                      <div className="mt-1.5 h-2 rounded-full bg-obsidian">
                        <div
                          className="h-2 rounded-full bg-accent"
                          style={{ width: `${Math.min(100, pct)}%` }}
                        />
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {tab === 'tenants' && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2 rounded-xl border border-borderSubtle bg-panel p-4 text-xs">
            <input
              placeholder="slug (e.g. acme-corp)"
              value={tenantSlug}
              onChange={(e) => setTenantSlug(e.target.value)}
              className="rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
            />
            <input
              placeholder="Display name"
              value={tenantName}
              onChange={(e) => setTenantName(e.target.value)}
              className="flex-1 min-w-[180px] rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
            />
            <select
              value={tenantTier}
              onChange={(e) => setTenantTier(e.target.value)}
              className="rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
            >
              <option value="starter">starter</option>
              <option value="pro">pro</option>
              <option value="enterprise">enterprise</option>
            </select>
            <button
              type="button"
              onClick={() => void handleCreateTenant()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3 py-2 font-medium text-white hover:bg-accentHover"
            >
              <Plus className="h-3.5 w-3.5" /> Add Tenant
            </button>
          </div>
          <div className="overflow-x-auto rounded-xl border border-borderSubtle bg-panel">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-borderSubtle text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Slug</th>
                  <th className="px-4 py-2.5">Name</th>
                  <th className="px-4 py-2.5">Plan</th>
                  <th className="px-4 py-2.5">Quota</th>
                  <th className="px-4 py-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle/70">
                {tenants.map((t) => (
                  <tr key={t.id}>
                    <td className="px-4 py-2.5 font-mono text-accent">{t.slug}</td>
                    <td className="px-4 py-2.5 text-slate-100">{t.name}</td>
                    <td className="px-4 py-2.5 text-slate-300">{t.planTier}</td>
                    <td className="px-4 py-2.5 text-slate-300">
                      {t.quotaBytes != null ? formatBytes(t.quotaBytes) : 'Default'}
                    </td>
                    <td className="px-4 py-2.5 text-emerald-300">{t.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'credentials' && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2 rounded-xl border border-borderSubtle bg-panel p-4 text-xs">
            <input
              placeholder="Label (e.g. client-app)"
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              className="flex-1 min-w-[160px] rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
            />
            <input
              placeholder="Scopes (read,write)"
              value={keyScopes}
              onChange={(e) => setKeyScopes(e.target.value)}
              className="w-44 rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
            />
            <button
              type="button"
              onClick={() => void handleCreateApiKey()}
              className="rounded-lg bg-accent px-3 py-2 font-medium text-white hover:bg-accentHover"
            >
              Issue API Key
            </button>
            <button
              type="button"
              onClick={() => void handleCreateS3Cred()}
              className="rounded-lg border border-borderSubtle bg-card px-3 py-2 font-medium text-slate-100 hover:bg-slate-800"
            >
              Issue S3 Key
            </button>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-borderSubtle bg-panel p-4 text-xs">
              <p className="mb-3 font-semibold text-white">API Keys ({keys.length})</p>
              <div className="space-y-2">
                {keys.map((k) => (
                  <div
                    key={k.id}
                    className="flex items-center justify-between rounded-lg border border-borderSubtle bg-card/70 px-3 py-2"
                  >
                    <div>
                      <p className="font-medium text-slate-100">{k.name}</p>
                      <p className="text-[11px] text-slate-400">
                        {k.scopes.join(', ')} {k.revokedAt ? '· REVOKED' : ''}
                      </p>
                    </div>
                    {!k.revokedAt && (
                      <button
                        type="button"
                        onClick={() =>
                          void vaultApi
                            .revokeKey(auth, k.id)
                            .then(() => refresh())
                            .catch((err) => notify('err', String(err.message ?? err)))
                        }
                        className="rounded p-1.5 text-rose-400 hover:bg-rose-500/15"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-borderSubtle bg-panel p-4 text-xs">
              <p className="mb-3 font-semibold text-white">S3 Credentials ({s3Creds.length})</p>
              <div className="space-y-2">
                {s3Creds.map((c) => (
                  <div
                    key={c.accessKeyId}
                    className="flex items-center justify-between rounded-lg border border-borderSubtle bg-card/70 px-3 py-2"
                  >
                    <div>
                      <p className="font-mono text-slate-100">{c.accessKeyId}</p>
                      <p className="text-[11px] text-slate-400">
                        {c.name} · {c.scopes.join(', ')} {c.revokedAt ? '· REVOKED' : ''}
                      </p>
                    </div>
                    {!c.revokedAt && (
                      <button
                        type="button"
                        onClick={() =>
                          void vaultApi
                            .revokeS3Cred(auth, c.accessKeyId)
                            .then(() => refresh())
                            .catch((err) => notify('err', String(err.message ?? err)))
                        }
                        className="rounded p-1.5 text-rose-400 hover:bg-rose-500/15"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === 'lifecycle' && (
        <div className="space-y-4 text-xs">
          <div className="flex flex-wrap items-end gap-3 rounded-xl border border-borderSubtle bg-panel p-4">
            <div>
              <label className="mb-1 block text-slate-400">Bucket</label>
              <input
                value={bucketName}
                onChange={(e) => setBucketName(e.target.value)}
                className="rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Soft-Delete Trash Days</label>
              <input
                type="number"
                min={0}
                max={365}
                value={softDeleteDays}
                onChange={(e) => setSoftDeleteDays(e.target.value)}
                className="w-28 rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
              />
            </div>
            <button
              type="button"
              onClick={() => void handleSaveSoftDelete()}
              className="rounded-lg bg-accent px-3 py-2 font-medium text-white hover:bg-accentHover"
            >
              Save Trash Policy
            </button>
          </div>

          <div className="flex flex-wrap gap-2 rounded-xl border border-borderSubtle bg-panel p-4">
            <input
              placeholder="Prefix (e.g. logs/)"
              value={lcPrefix}
              onChange={(e) => setLcPrefix(e.target.value)}
              className="rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
            />
            <input
              type="number"
              min={1}
              placeholder="Expire after days"
              value={lcDays}
              onChange={(e) => setLcDays(e.target.value)}
              className="w-36 rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
            />
            <button
              type="button"
              onClick={() => void handleAddLifecycle()}
              className="rounded-lg bg-card px-3 py-2 font-medium text-slate-100 hover:bg-slate-800"
            >
              Add Lifecycle Rule
            </button>
          </div>

          <div className="rounded-xl border border-borderSubtle bg-panel p-4 space-y-2">
            {lifecycleRules.length === 0 && (
              <p className="text-slate-400">No lifecycle rules for bucket "{bucketName}".</p>
            )}
            {lifecycleRules.map((r) => (
              <div
                key={r.id}
                className="flex items-center justify-between rounded-lg border border-borderSubtle bg-card/70 px-3 py-2"
              >
                <span>
                  prefix=<code>{r.prefix || '*'}</code> · expire={r.expireAfterDays ?? '—'}d · keep=
                  {r.keepLastVersions ?? '—'}
                </span>
                <button
                  type="button"
                  onClick={() =>
                    void vaultApi
                      .deleteLifecycle(auth, bucketName, r.id)
                      .then(() => refresh())
                      .catch((err) => notify('err', String(err.message ?? err)))
                  }
                  className="rounded p-1.5 text-rose-400 hover:bg-rose-500/15"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'audit' && (
        <div className="overflow-x-auto rounded-xl border border-borderSubtle bg-panel">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-borderSubtle text-slate-400">
              <tr>
                <th className="px-4 py-2.5">ID</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Resource</th>
                <th className="px-4 py-2.5">Outcome</th>
                <th className="px-4 py-2.5">Detail</th>
                <th className="px-4 py-2.5">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle/70">
              {audit.map((ev) => (
                <tr key={ev.id}>
                  <td className="px-4 py-2.5 font-mono text-slate-500">{ev.id}</td>
                  <td className="px-4 py-2.5 font-medium text-slate-100">{ev.action}</td>
                  <td className="px-4 py-2.5 text-slate-300">
                    {ev.resourceType}: {ev.resourceId}
                  </td>
                  <td className="px-4 py-2.5 text-emerald-300">{ev.outcome}</td>
                  <td className="px-4 py-2.5 text-slate-400">{ev.detail || '—'}</td>
                  <td className="px-4 py-2.5 text-slate-400">{formatTime(ev.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
