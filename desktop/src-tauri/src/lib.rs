use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::State;
use vault_sync_core::worker::{run_sync_cycle, AuthMode, SyncCycleReport, WorkerConfig};
use vault_sync_core::{sha256_file, ConflictRecord, SyncStatusSummary, SyncStore};

struct SyncConfigState {
    server_url: String,
    sync_root: PathBuf,
    auth_mode: AuthMode,
    credential: String,
}

struct AppState {
    store: Mutex<Option<SyncStore>>,
    config: Mutex<Option<SyncConfigState>>,
}

#[tauri::command]
fn init_sync(db_path: String, state: State<'_, AppState>) -> Result<SyncStatusSummary, String> {
    let store = SyncStore::open(&PathBuf::from(db_path)).map_err(|e| e.to_string())?;
    let summary = store.status().map_err(|e| e.to_string())?;
    *state.store.lock().map_err(|e| e.to_string())? = Some(store);
    Ok(summary)
}

#[tauri::command]
fn configure_sync(
    server_url: String,
    sync_root: String,
    auth_mode: String,
    credential: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let parsed_mode = if auth_mode.eq_ignore_ascii_case("bearer") {
        AuthMode::Bearer
    } else {
        AuthMode::ApiKey
    };
    *state.config.lock().map_err(|e| e.to_string())? = Some(SyncConfigState {
        server_url,
        sync_root: PathBuf::from(sync_root),
        auth_mode: parsed_mode,
        credential,
    });
    Ok(())
}

#[tauri::command]
fn sync_now(state: State<'_, AppState>) -> Result<SyncCycleReport, String> {
    let cfg_guard = state.config.lock().map_err(|e| e.to_string())?;
    let cfg = cfg_guard
        .as_ref()
        .ok_or("Configure server URL, folder, and credential first")?;
    let store_guard = state.store.lock().map_err(|e| e.to_string())?;
    let store = store_guard.as_ref().ok_or("Sync store not initialized")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs() as i64;
    let worker_cfg = WorkerConfig {
        server_url: cfg.server_url.clone(),
        auth_mode: cfg.auth_mode.clone(),
        credential: cfg.credential.clone(),
        timeout_secs: 30,
    };
    run_sync_cycle(store, &worker_cfg, &cfg.sync_root, now).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_status(state: State<'_, AppState>) -> Result<SyncStatusSummary, String> {
    let guard = state.store.lock().map_err(|e| e.to_string())?;
    let store = guard.as_ref().ok_or("Sync store not initialized")?;
    store.status().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_conflicts(state: State<'_, AppState>) -> Result<Vec<ConflictRecord>, String> {
    let guard = state.store.lock().map_err(|e| e.to_string())?;
    let store = guard.as_ref().ok_or("Sync store not initialized")?;
    store.list_conflicts().map_err(|e| e.to_string())
}

#[tauri::command]
fn set_selective_folders(
    prefixes: Vec<String>,
    state: State<'_, AppState>,
) -> Result<SyncStatusSummary, String> {
    let guard = state.store.lock().map_err(|e| e.to_string())?;
    let store = guard.as_ref().ok_or("Sync store not initialized")?;
    store
        .set_selective_prefixes(&prefixes)
        .map_err(|e| e.to_string())?;
    store.status().map_err(|e| e.to_string())
}

#[tauri::command]
fn queue_local_upload(
    object_id: String,
    local_path: String,
    idempotency_key: String,
    state: State<'_, AppState>,
) -> Result<i64, String> {
    let guard = state.store.lock().map_err(|e| e.to_string())?;
    let store = guard.as_ref().ok_or("Sync store not initialized")?;
    let p = PathBuf::from(&local_path);
    let sha = sha256_file(&p).ok();
    store
        .enqueue_put(&object_id, &p, &idempotency_key, sha.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn queue_local_delete(
    object_id: String,
    idempotency_key: String,
    state: State<'_, AppState>,
) -> Result<i64, String> {
    let guard = state.store.lock().map_err(|e| e.to_string())?;
    let store = guard.as_ref().ok_or("Sync store not initialized")?;
    store
        .enqueue_delete(&object_id, &idempotency_key)
        .map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState {
            store: Mutex::new(None),
            config: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            init_sync,
            configure_sync,
            sync_now,
            get_status,
            get_conflicts,
            set_selective_folders,
            queue_local_upload,
            queue_local_delete
        ])
        .run(tauri::generate_context!())
        .expect("error while running Vault Sync desktop application");
}
