import { useState } from 'react';
import { HardDrive, KeyRound, Mail } from 'lucide-react';
import { type AuthConfig, vaultApi } from '../lib/api';

interface AuthGateProps {
  onAuthenticated: (auth: AuthConfig, label: string) => void;
}

export function AuthGate({ onAuthenticated }: AuthGateProps) {
  const defaultAuthUrl = (import.meta.env.VITE_SUPABASE_URL as string | undefined) ?? '';
  const defaultAnonKey = (import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined) ?? '';

  const [tab, setTab] = useState<'account' | 'api-key'>('account');
  const [baseUrl, setBaseUrl] = useState('');
  const [authUrl, setAuthUrl] = useState(defaultAuthUrl);
  const [anonKey, setAnonKey] = useState(defaultAnonKey);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleAccountSignIn(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!authUrl.trim() || !anonKey.trim()) {
      setError('Enter your Auth Provider URL and anon/public key (or configure VITE_SUPABASE_URL / VITE_SUPABASE_ANON_KEY).');
      return;
    }
    setBusy(true);
    try {
      const res = await vaultApi.signInWithPassword(authUrl, anonKey, email, password);
      onAuthenticated({ baseUrl, mode: 'bearer', credential: res.accessToken }, res.email ?? email);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setBusy(false);
    }
  }

  function handleApiKeySignIn(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!apiKey.trim()) {
      setError('Enter an API key.');
      return;
    }
    onAuthenticated({ baseUrl, mode: 'api-key', credential: apiKey.trim() }, 'API Key');
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-obsidian px-4">
      <div className="w-full max-w-md rounded-2xl border border-borderSubtle bg-panel p-7 shadow-2xl">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-accent/15 text-accent">
            <HardDrive className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white">Sign in to Vault Cloud</h1>
            <p className="text-xs text-slate-400">Encrypted multi-tenant object storage</p>
          </div>
        </div>

        <div className="mb-5 flex rounded-lg border border-borderSubtle bg-obsidian p-0.5 text-xs font-medium">
          <button
            type="button"
            onClick={() => {
              setTab('account');
              setError(null);
            }}
            className={`flex flex-1 items-center justify-center gap-1.5 rounded-md py-2 transition ${
              tab === 'account' ? 'bg-card text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Mail className="h-3.5 w-3.5" /> Account Login
          </button>
          <button
            type="button"
            onClick={() => {
              setTab('api-key');
              setError(null);
            }}
            className={`flex flex-1 items-center justify-center gap-1.5 rounded-md py-2 transition ${
              tab === 'api-key' ? 'bg-card text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" /> Operator API Key
          </button>
        </div>

        {tab === 'account' ? (
          <form onSubmit={(e) => void handleAccountSignIn(e)} className="space-y-3 text-xs">
            <div>
              <label className="mb-1 block text-slate-400">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                className="w-full rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
              />
            </div>
            <details className="rounded-lg border border-borderSubtle/70 bg-obsidian/60 p-2.5">
              <summary className="cursor-pointer text-slate-400 hover:text-slate-200">
                Server &amp; Auth Provider Settings
              </summary>
              <div className="mt-2.5 space-y-2">
                <input
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder="Vault API URL (blank = same origin)"
                  className="w-full rounded-md border border-borderSubtle bg-panel px-2.5 py-1.5 text-slate-100"
                />
                <input
                  value={authUrl}
                  onChange={(e) => setAuthUrl(e.target.value)}
                  placeholder="Supabase / OIDC URL (https://...)"
                  className="w-full rounded-md border border-borderSubtle bg-panel px-2.5 py-1.5 text-slate-100"
                />
                <input
                  value={anonKey}
                  onChange={(e) => setAnonKey(e.target.value)}
                  placeholder="Public anon key"
                  className="w-full rounded-md border border-borderSubtle bg-panel px-2.5 py-1.5 text-slate-100"
                />
              </div>
            </details>
            {error && <p className="rounded-md bg-rose-500/15 px-3 py-2 text-rose-300">{error}</p>}
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-lg bg-accent py-2.5 font-medium text-white hover:bg-accentHover disabled:opacity-50"
            >
              {busy ? 'Signing in…' : 'Sign In'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleApiKeySignIn} className="space-y-3 text-xs">
            <div>
              <label className="mb-1 block text-slate-400">Vault API URL (blank = same origin)</label>
              <input
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="http://127.0.0.1:8081"
                className="w-full rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-slate-400">API Key</label>
              <input
                type="password"
                required
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="Paste operator API key"
                className="w-full rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-slate-100"
              />
            </div>
            {error && <p className="rounded-md bg-rose-500/15 px-3 py-2 text-rose-300">{error}</p>}
            <button
              type="submit"
              className="w-full rounded-lg bg-accent py-2.5 font-medium text-white hover:bg-accentHover"
            >
              Connect with API Key
            </button>
          </form>
        )}

        <p className="mt-4 text-center text-[11px] text-slate-500">
          Sessions live in <code>sessionStorage</code> only and clear when this tab closes.
        </p>
      </div>
    </div>
  );
}
