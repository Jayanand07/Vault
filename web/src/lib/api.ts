export type AuthMode = 'api-key' | 'bearer';

export interface AuthConfig {
  baseUrl: string;
  mode: AuthMode;
  credential: string;
}

export interface ObjectMetaItem {
  objectId: string;
  version: number;
  status: string;
  sizeBytes: number;
  checksum: string;
  contentType: string;
  durabilityTier: string;
  createdAt: string;
  legalHold: boolean;
  retentionUntil?: string | null;
  customMetadata?: string | null;
  changeSeq?: number | null;
}

export interface SyncChangeItem {
  changeSeq: number;
  objectId: string;
  version: number;
  status: string;
  sizeBytes: number;
  checksumSha256: string;
  etag?: string | null;
  contentType?: string | null;
  createdAt: string;
  legalHold: boolean;
  retentionUntil?: string | null;
}

export interface ShareLinkSummary {
  id: string;
  objectId: string;
  createdBy?: string | null;
  allowDownload: boolean;
  maxDownloads?: number | null;
  downloadCount: number;
  passwordProtected: boolean;
  expiresAt: string;
  revokedAt?: string | null;
  createdAt: string;
}

export interface IssuedShareLink {
  id: string;
  objectId: string;
  token: string;
  sharePath: string;
  allowDownload: boolean;
  maxDownloads?: number | null;
  passwordProtected: boolean;
  expiresAt: string;
  createdAt: string;
}

export interface ClusterNodeStatus {
  nodeId: string;
  address: string;
  status: string;
  isLeader: boolean;
  isSelf: boolean;
  lastHeartbeat?: string | null;
  diskUsableBytes?: number;
  diskTotalBytes?: number;
}

export interface ClusterStatus {
  leaderId: string;
  leaderAddress: string;
  term: number;
  nodes: ClusterNodeStatus[];
  activeNodeCount: number;
  totalNodeCount: number;
  quorumRequired: number;
  quorumSatisfied: boolean;
}

export interface BucketSummary {
  name: string;
  ownerCredentialId?: string | null;
  softDeleteRetentionDays?: number | null;
  createdAt?: string | null;
}

export interface TenantItem {
  id: string;
  slug: string;
  name: string;
  planTier: string;
  quotaBytes?: number | null;
  status: string;
  createdAt: string;
}

export interface ApiKeySummary {
  id: string;
  name: string;
  scopes: string[];
  createdAt: string;
  revokedAt?: string | null;
  lastUsedAt?: string | null;
}

export interface S3CredentialSummary {
  accessKeyId: string;
  name: string;
  keyId: string;
  scopes: string[];
  createdAt: string;
  revokedAt?: string | null;
}

export interface LifecycleRule {
  id: string;
  bucketName: string;
  prefix: string;
  expireAfterDays?: number | null;
  keepLastVersions?: number | null;
  enabled: boolean;
  createdAt: string;
}

export interface AuditEventItem {
  id: number;
  actorId?: string | null;
  action: string;
  resourceType?: string | null;
  resourceId?: string | null;
  outcome: string;
  detail?: string | null;
  createdAt: string;
}

export class ApiError extends Error {
  status: number;
  code: string;
  requestId?: string;

  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

const SESSION_KEY = 'vault.web.auth.v1';

export function loadSessionAuth(): AuthConfig {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return { baseUrl: '', mode: 'api-key', credential: '' };
    const parsed = JSON.parse(raw) as Partial<AuthConfig>;
    return {
      baseUrl: typeof parsed.baseUrl === 'string' ? parsed.baseUrl : '',
      mode: parsed.mode === 'bearer' ? 'bearer' : 'api-key',
      credential: typeof parsed.credential === 'string' ? parsed.credential : '',
    };
  } catch {
    return { baseUrl: '', mode: 'api-key', credential: '' };
  }
}

export function saveSessionAuth(auth: AuthConfig): void {
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(auth));
}

export function clearSessionAuth(): void {
  sessionStorage.removeItem(SESSION_KEY);
}

function buildUrl(auth: AuthConfig, path: string): string {
  const base = auth.baseUrl.trim().replace(/\/+$/, '');
  return `${base}${path}`;
}

function buildHeaders(auth: AuthConfig, extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...(extra ?? {}) };
  if (auth.credential.trim()) {
    if (auth.mode === 'bearer') {
      headers['Authorization'] = `Bearer ${auth.credential.trim()}`;
    } else {
      headers['X-API-Key'] = auth.credential.trim();
    }
  }
  return headers;
}

async function parseError(resp: Response): Promise<ApiError> {
  const reqId = resp.headers.get('X-Request-Id') ?? undefined;
  try {
    const json = (await resp.json()) as { code?: string; message?: string; requestId?: string };
    return new ApiError(
      resp.status,
      json.code ?? `HTTP_${resp.status}`,
      json.message ?? resp.statusText,
      json.requestId ?? reqId,
    );
  } catch {
    const text = await resp.text().catch(() => '');
    return new ApiError(resp.status, `HTTP_${resp.status}`, text || resp.statusText, reqId);
  }
}

async function requestJson<T>(
  auth: AuthConfig,
  path: string,
  init?: RequestInit & { extraHeaders?: Record<string, string> },
): Promise<T> {
  const { extraHeaders, ...rest } = init ?? {};
  const resp = await fetch(buildUrl(auth, path), {
    ...rest,
    headers: buildHeaders(auth, extraHeaders),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  if (resp.status === 204) {
    return undefined as T;
  }
  return (await resp.json()) as T;
}

export const vaultApi = {
  clusterStatus: (auth: AuthConfig) => requestJson<ClusterStatus>(auth, '/api/v1/cluster/status'),

  listBuckets: (auth: AuthConfig) => requestJson<BucketSummary[]>(auth, '/api/v1/buckets'),

  createBucket: (auth: AuthConfig, name: string) =>
    requestJson<BucketSummary>(auth, `/api/v1/buckets/${encodeURIComponent(name)}`, {
      method: 'PUT',
    }),

  signInWithPassword: async (
    supabaseUrl: string,
    anonKey: string,
    email: string,
    password: string,
  ): Promise<{ accessToken: string; email?: string }> => {
    const base = supabaseUrl.trim().replace(/\/+$/, '');
    const resp = await fetch(`${base}/auth/v1/token?grant_type=password`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        apikey: anonKey.trim(),
      },
      body: JSON.stringify({ email: email.trim(), password }),
    });
    if (!resp.ok) {
      const errBody = await resp.json().catch(() => ({} as { error_description?: string; msg?: string }));
      throw new ApiError(
        resp.status,
        'AUTH_FAILED',
        errBody.error_description ?? errBody.msg ?? 'Invalid email or password',
      );
    }
    const data = (await resp.json()) as { access_token?: string; user?: { email?: string } };
    if (!data.access_token) {
      throw new ApiError(401, 'AUTH_FAILED', 'Identity provider did not return an access token');
    }
    return { accessToken: data.access_token, email: data.user?.email };
  },

  searchObjects: (auth: AuthConfig, q: string, prefix: string, limit = 100) => {
    const params = new URLSearchParams({ q, prefix, limit: String(limit) });
    return requestJson<{ results: ObjectMetaItem[]; count: number }>(
      auth,
      `/api/v1/platform/search?${params.toString()}`,
    );
  },

  uploadObject: async (
    auth: AuthConfig,
    key: string,
    file: File,
    durability: string,
    idempotencyKey: string,
  ) => {
    const params = new URLSearchParams({ key });
    const resp = await fetch(buildUrl(auth, `/api/v1/objects?${params.toString()}`), {
      method: 'PUT',
      headers: buildHeaders(auth, {
        'Content-Type': file.type || 'application/octet-stream',
        'X-Vault-Durability': durability,
        'X-Idempotency-Key': idempotencyKey,
      }),
      body: file,
    });
    if (!resp.ok) throw await parseError(resp);
    return resp.json();
  },

  downloadObjectBlob: async (auth: AuthConfig, key: string): Promise<{ blob: Blob; contentType: string }> => {
    const params = new URLSearchParams({ key });
    const resp = await fetch(buildUrl(auth, `/api/v1/objects?${params.toString()}`), {
      headers: buildHeaders(auth),
    });
    if (!resp.ok) throw await parseError(resp);
    const contentType = resp.headers.get('Content-Type') ?? 'application/octet-stream';
    const blob = await resp.blob();
    return { blob, contentType };
  },

  deleteObject: (auth: AuthConfig, key: string) => {
    const params = new URLSearchParams({ key });
    return requestJson<void>(auth, `/api/v1/objects?${params.toString()}`, { method: 'DELETE' });
  },

  listVersions: (auth: AuthConfig, key: string) => {
    const params = new URLSearchParams({ key });
    return requestJson<{ objectId: string; versions: ObjectMetaItem[] }>(
      auth,
      `/api/v1/platform/versions?${params.toString()}`,
    );
  },

  restoreVersion: (auth: AuthConfig, key: string, version: number) => {
    const params = new URLSearchParams({ key, version: String(version) });
    return requestJson<{ objectId: string; restoredFromVersion: number; checksum: string; sizeBytes: number }>(
      auth,
      `/api/v1/platform/restore?${params.toString()}`,
      { method: 'POST' },
    );
  },

  updateMetadata: (auth: AuthConfig, key: string, metadata: Record<string, string>) => {
    const params = new URLSearchParams({ key });
    return requestJson<ObjectMetaItem>(auth, `/api/v1/platform/metadata?${params.toString()}`, {
      method: 'PUT',
      extraHeaders: { 'Content-Type': 'application/json' },
      body: JSON.stringify(metadata),
    });
  },

  updateRetention: (
    auth: AuthConfig,
    key: string,
    payload: { retentionUntil?: string; legalHold?: boolean },
  ) => {
    const params = new URLSearchParams({ key });
    return requestJson<ObjectMetaItem>(auth, `/api/v1/platform/retention?${params.toString()}`, {
      method: 'PUT',
      extraHeaders: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  syncChanges: (auth: AuthConfig, cursor: number, limit = 100) => {
    const params = new URLSearchParams({ cursor: String(cursor), limit: String(limit) });
    return requestJson<{ changes: SyncChangeItem[]; nextCursor: number; hasMore: boolean }>(
      auth,
      `/api/v1/sync/changes?${params.toString()}`,
    );
  },

  listShares: (auth: AuthConfig, key: string) => {
    const params = new URLSearchParams({ key });
    return requestJson<ShareLinkSummary[]>(auth, `/api/v1/shares?${params.toString()}`);
  },

  createShare: (
    auth: AuthConfig,
    body: {
      objectId: string;
      ttlSeconds: number;
      maxDownloads?: number | null;
      allowDownload: boolean;
      password?: string;
    },
  ) =>
    requestJson<IssuedShareLink>(auth, '/api/v1/shares', {
      method: 'POST',
      extraHeaders: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),

  revokeShare: (auth: AuthConfig, id: string) =>
    requestJson<void>(auth, `/api/v1/shares/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  listTenants: (auth: AuthConfig) => requestJson<TenantItem[]>(auth, '/api/v1/admin/tenants'),

  createTenant: (
    auth: AuthConfig,
    body: { slug: string; name: string; planTier: string; quotaBytes?: number | null },
  ) =>
    requestJson<TenantItem>(auth, '/api/v1/admin/tenants', {
      method: 'POST',
      extraHeaders: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),

  listKeys: (auth: AuthConfig) => requestJson<ApiKeySummary[]>(auth, '/api/v1/admin/keys'),

  createKey: (auth: AuthConfig, name: string, scopes: string[]) =>
    requestJson<{ id: string; name: string; key: string; scopes: string[] }>(auth, '/api/v1/admin/keys', {
      method: 'POST',
      extraHeaders: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, scopes }),
    }),

  revokeKey: (auth: AuthConfig, id: string) =>
    requestJson<void>(auth, `/api/v1/admin/keys/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  listS3Creds: (auth: AuthConfig) =>
    requestJson<S3CredentialSummary[]>(auth, '/api/v1/admin/s3-credentials'),

  createS3Cred: (auth: AuthConfig, name: string, scopes: string[]) =>
    requestJson<{ accessKeyId: string; secretAccessKey: string; name: string; scopes: string[] }>(
      auth,
      '/api/v1/admin/s3-credentials',
      {
        method: 'POST',
        extraHeaders: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, scopes }),
      },
    ),

  revokeS3Cred: (auth: AuthConfig, accessKeyId: string) =>
    requestJson<void>(auth, `/api/v1/admin/s3-credentials/${encodeURIComponent(accessKeyId)}`, {
      method: 'DELETE',
    }),

  setSoftDelete: (auth: AuthConfig, bucket: string, retentionDays: number) =>
    requestJson<{ bucket: string; softDeleteRetentionDays: number | null }>(
      auth,
      `/api/v1/buckets/${encodeURIComponent(bucket)}/soft-delete`,
      {
        method: 'PUT',
        extraHeaders: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ retentionDays }),
      },
    ),

  listLifecycle: (auth: AuthConfig, bucket: string) =>
    requestJson<LifecycleRule[]>(auth, `/api/v1/buckets/${encodeURIComponent(bucket)}/lifecycle`),

  createLifecycle: (
    auth: AuthConfig,
    bucket: string,
    body: { prefix: string; expireAfterDays?: number | null; keepLastVersions?: number | null },
  ) =>
    requestJson<LifecycleRule>(auth, `/api/v1/buckets/${encodeURIComponent(bucket)}/lifecycle`, {
      method: 'POST',
      extraHeaders: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),

  deleteLifecycle: (auth: AuthConfig, bucket: string, ruleId: string) =>
    requestJson<void>(
      auth,
      `/api/v1/buckets/${encodeURIComponent(bucket)}/lifecycle/${encodeURIComponent(ruleId)}`,
      { method: 'DELETE' },
    ),

  listAuditEvents: (auth: AuthConfig, limit = 50, action?: string, beforeId?: number) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (action) params.set('action', action);
    if (beforeId != null) params.set('beforeId', String(beforeId));
    return requestJson<{ events: AuditEventItem[]; count: number; nextBeforeId?: number }>(
      auth,
      `/api/v1/admin/audit-events?${params.toString()}`,
    );
  },
};
