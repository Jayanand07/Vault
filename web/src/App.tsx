import { useCallback, useEffect, useState } from 'react';
import { HardDrive, LogOut, ShieldCheck, FolderKanban } from 'lucide-react';
import {
  type AuthConfig,
  clearSessionAuth,
  loadSessionAuth,
  saveSessionAuth,
} from './lib/api';
import { AuthGate } from './components/AuthGate';
import { DrivePage } from './pages/DrivePage';
import { AdminPage } from './pages/AdminPage';

type Route = 'app' | 'admin';

export function App() {
  const [route, setRoute] = useState<Route>(() =>
    window.location.hash.startsWith('#/admin') ? 'admin' : 'app',
  );
  const [auth, setAuth] = useState<AuthConfig>(() => loadSessionAuth());
  const [sessionLabel, setSessionLabel] = useState<string>(() =>
    auth.credential ? (auth.mode === 'bearer' ? 'Signed-in User' : 'Operator API Key') : '',
  );
  const [toast, setToast] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(null);

  useEffect(() => {
    const onHash = () => setRoute(window.location.hash.startsWith('#/admin') ? 'admin' : 'app');
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const notify = useCallback((kind: 'ok' | 'err', msg: string) => {
    setToast({ kind, msg });
    window.setTimeout(() => setToast(null), 4000);
  }, []);

  function navigate(target: Route) {
    window.location.hash = target === 'admin' ? '#/admin' : '#/app';
    setRoute(target);
  }

  if (!auth.credential.trim()) {
    return (
      <AuthGate
        onAuthenticated={(next, label) => {
          saveSessionAuth(next);
          setAuth(next);
          setSessionLabel(label);
        }}
      />
    );
  }

  return (
    <div className="flex min-h-screen bg-obsidian text-slate-100">
      <aside className="flex w-64 shrink-0 flex-col border-r border-borderSubtle bg-panel">
        <div className="flex items-center gap-2.5 border-b border-borderSubtle px-5 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent/15 text-accent">
            <HardDrive className="h-4 w-4" />
          </div>
          <div>
            <p className="text-sm font-semibold text-white">Vault Cloud</p>
            <p className="text-[11px] text-slate-400">Encrypted Object Storage</p>
          </div>
        </div>

        <nav className="space-y-1 p-3 text-xs font-medium">
          <button
            type="button"
            onClick={() => navigate('app')}
            className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 transition ${
              route === 'app'
                ? 'bg-accent/15 text-accent'
                : 'text-slate-300 hover:bg-card hover:text-white'
            }`}
          >
            <FolderKanban className="h-4 w-4" /> Drive Workspace
          </button>
          <button
            type="button"
            onClick={() => navigate('admin')}
            className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 transition ${
              route === 'admin'
                ? 'bg-accent/15 text-accent'
                : 'text-slate-300 hover:bg-card hover:text-white'
            }`}
          >
            <ShieldCheck className="h-4 w-4" /> Admin Console
          </button>
        </nav>

        <div className="mt-auto space-y-2 border-t border-borderSubtle p-4 text-xs">
          <p className="truncate font-medium text-slate-200">{sessionLabel}</p>
          <p className="text-[10px] text-slate-500">
            {auth.mode === 'bearer' ? 'JWT Session' : 'API Key'} · sessionStorage only
          </p>
          <button
            type="button"
            onClick={() => {
              clearSessionAuth();
              setAuth({ baseUrl: '', mode: 'api-key', credential: '' });
              setSessionLabel('');
              notify('ok', 'Signed out.');
            }}
            className="flex w-full items-center justify-center gap-1.5 rounded-md border border-borderSubtle py-1.5 text-slate-300 hover:bg-card hover:text-white"
          >
            <LogOut className="h-3.5 w-3.5" /> Sign Out
          </button>
        </div>
      </aside>

      <main className="vault-scroll flex-1 overflow-y-auto p-6">
        <div className="mx-auto max-w-6xl">
          {route === 'app' ? (
            <DrivePage auth={auth} notify={notify} />
          ) : (
            <AdminPage auth={auth} notify={notify} />
          )}
        </div>
      </main>

      {toast && (
        <div
          className={`fixed bottom-5 right-5 z-50 rounded-lg border px-4 py-2.5 text-xs font-medium shadow-xl ${
            toast.kind === 'ok'
              ? 'border-emerald-500/40 bg-emerald-950/90 text-emerald-200'
              : 'border-rose-500/40 bg-rose-950/90 text-rose-200'
          }`}
        >
          {toast.msg}
        </div>
      )}
    </div>
  );
}
