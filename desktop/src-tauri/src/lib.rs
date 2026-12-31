use std::path::PathBuf;
use std::sync::Mutex;
use tauri::State;
use vault_sync_core::{sha256_file, SyncStatusSummary, SyncStore};

struct AppState {
    store: Mutex<Option<SyncStore>>,
}

#[tauri::command]
fn init_sync(db_path: String, state: State<'_, AppState>) -> Result<SyncStatusSummary, String> {
    let store = SyncStore::open(&PathBuf::from(db_path)).map_err(|e| e.to_string())?;
    let summary = store.status().map_err(|e| e.to_string())?;
    *state.store.lock().map_err(|e| e.to_string())? = Some(store);
    Ok(summary)
}

#[tauri::command]
fn get_status(state: State<'_, AppState>) -> Result<SyncStatusSummary, String> {
    let guard = state.store.lock().map_err(|e| e.to_string())?;
    let store = guard.as_ref().ok_or("Sync store not initialized")?;
    store.status().map_err(|e| e.to_string())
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState {
            store: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            init_sync,
            get_status,
            set_selective_folders,
            queue_local_upload
        ])
        .run(tauri::generate_context!())
        .expect("error while running Vault Sync desktop application");
}
