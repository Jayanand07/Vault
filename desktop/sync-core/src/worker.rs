use crate::{
    sha256_bytes, sha256_file, OutboxOp, PlannedActionKind, RemoteChange, SyncError, SyncStore,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMode {
    ApiKey,
    Bearer,
}

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub server_url: String,
    pub auth_mode: AuthMode,
    pub credential: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SyncCycleReport {
    pub uploaded: usize,
    pub deleted_remote: usize,
    pub downloaded: usize,
    pub deleted_local: usize,
    pub conflicts_created: usize,
    pub errors: Vec<String>,
    pub cursor: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangesPage {
    changes: Vec<RemoteChange>,
    next_cursor: i64,
    has_more: bool,
}

pub fn run_sync_cycle(
    store: &SyncStore,
    config: &WorkerConfig,
    sync_root: &Path,
    now_epoch: i64,
) -> Result<SyncCycleReport, SyncError> {
    fs::create_dir_all(sync_root)?;
    let base = config.server_url.trim().trim_end_matches('/').to_string();
    if base.is_empty() {
        return Err(SyncError::Http("Server URL is required".to_string()));
    }
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(config.timeout_secs.max(5)))
        .build();

    let mut report = SyncCycleReport::default();

    // 1. Drain due offline outbox operations (PUT / DELETE) with X-Idempotency-Key
    let pending = store.pending_outbox(now_epoch, 50)?;
    for entry in pending {
        let key_q = encode_query_component(&entry.object_id);
        let url = format!("{base}/api/v1/objects?key={key_q}");
        match entry.op {
            OutboxOp::Put => {
                let Some(ref path_str) = entry.local_path else {
                    let msg = format!("Outbox PUT #{} missing local_path", entry.id);
                    store.record_outbox_error(entry.id, now_epoch, &msg)?;
                    report.errors.push(msg);
                    continue;
                };
                let path = Path::new(path_str);
                let bytes = match fs::read(path) {
                    Ok(b) => b,
                    Err(e) => {
                        let msg = format!("Failed reading {}: {e}", path.display());
                        store.record_outbox_error(entry.id, now_epoch, &msg)?;
                        report.errors.push(msg);
                        continue;
                    }
                };
                let sha = sha256_bytes(&bytes);
                match send_with_redirect(
                    &agent,
                    "PUT",
                    &url,
                    config,
                    Some(&entry.idempotency_key),
                    Some(&bytes),
                ) {
                    Ok(code) if (200..300).contains(&code) => {
                        store.mark_outbox_done(entry.id)?;
                        store.record_synced(&entry.object_id, &entry.object_id, 0, &sha, now_epoch)?;
                        report.uploaded += 1;
                    }
                    Ok(code) => {
                        let msg = format!("PUT {} returned HTTP {code}", entry.object_id);
                        store.record_outbox_error(entry.id, now_epoch, &msg)?;
                        report.errors.push(msg);
                    }
                    Err(e) => {
                        let msg = format!("PUT {} failed: {e}", entry.object_id);
                        store.record_outbox_error(entry.id, now_epoch, &msg)?;
                        report.errors.push(msg);
                    }
                }
            }
            OutboxOp::Delete => {
                match send_with_redirect(
                    &agent,
                    "DELETE",
                    &url,
                    config,
                    Some(&entry.idempotency_key),
                    None,
                ) {
                    Ok(code) if (200..300).contains(&code) || code == 404 => {
                        store.mark_outbox_done(entry.id)?;
                        if code == 404 {
                            store.remove_indexed(&entry.object_id)?;
                        }
                        // On 2xx, retain local_index until step 2 sees the TOMBSTONED change
                        // so clean local files delete cleanly while dirty offline edits become conflict copies.
                        report.deleted_remote += 1;
                    }
                    Ok(code) => {
                        let msg = format!("DELETE {} returned HTTP {code}", entry.object_id);
                        store.record_outbox_error(entry.id, now_epoch, &msg)?;
                        report.errors.push(msg);
                    }
                    Err(e) => {
                        let msg = format!("DELETE {} failed: {e}", entry.object_id);
                        store.record_outbox_error(entry.id, now_epoch, &msg)?;
                        report.errors.push(msg);
                    }
                }
            }
        }
    }

    // 2. Pull delta pages from /api/v1/sync/changes and apply safely without losing failed items
    let mut cursor = store.cursor()?;
    loop {
        let feed_url = format!("{base}/api/v1/sync/changes?cursor={cursor}&limit=200");
        let page: ChangesPage = match fetch_json(&agent, &feed_url, config) {
            Ok(p) => p,
            Err(e) => {
                report.errors.push(format!("Change feed failed: {e}"));
                break;
            }
        };

        let planned = store.plan_remote_changes_without_advancing(&page.changes, sync_root)?;
        let mut page_ok = true;
        for (change, action) in page.changes.iter().zip(planned.iter()) {
            let target_path = sync_root.join(&action.target_rel_path);
            match action.kind {
                PlannedActionKind::SkipFiltered => {}
                PlannedActionKind::DeleteLocal => {
                    if target_path.exists() {
                        if let Err(e) = fs::remove_file(&target_path) {
                            report
                                .errors
                                .push(format!("Delete local {} failed: {e}", action.object_id));
                            page_ok = false;
                            continue;
                        }
                    }
                    store.remove_indexed(&action.object_id)?;
                    report.deleted_local += 1;
                }
                PlannedActionKind::ConflictCopy => {
                    let Some(ref backup_rel) = action.conflict_backup_rel_path else {
                        page_ok = false;
                        continue;
                    };
                    let backup_path = sync_root.join(backup_rel);
                    if let Some(parent) = backup_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if target_path.exists() && !backup_path.exists() {
                        fs::copy(&target_path, &backup_path)?;
                    }
                    store.record_conflict(
                        &action.object_id,
                        backup_rel,
                        &change.status,
                        change.change_seq,
                        now_epoch,
                    )?;
                    report.conflicts_created += 1;

                    if change.status.eq_ignore_ascii_case("TOMBSTONED") {
                        if target_path.exists() {
                            fs::remove_file(&target_path)?;
                        }
                        store.remove_indexed(&action.object_id)?;
                        report.deleted_local += 1;
                    } else if let Err(e) = download_verified(&agent, &base, config, change, &target_path) {
                        report.errors.push(format!("Conflict download {} failed: {e}", action.object_id));
                        page_ok = false;
                        continue;
                    } else {
                        store.record_synced(
                            &action.object_id,
                            &action.target_rel_path,
                            change.version,
                            &change.checksum_sha256,
                            now_epoch,
                        )?;
                        report.downloaded += 1;
                    }
                }
                PlannedActionKind::Download => {
                    if target_path.exists() {
                        let actual = sha256_file(&target_path)?;
                        if actual == change.checksum_sha256 {
                            store.record_synced(
                                &action.object_id,
                                &action.target_rel_path,
                                change.version,
                                &actual,
                                now_epoch,
                            )?;
                            continue;
                        }
                    }
                    match download_verified(&agent, &base, config, change, &target_path) {
                        Ok(()) => {
                            store.record_synced(
                                &action.object_id,
                                &action.target_rel_path,
                                change.version,
                                &change.checksum_sha256,
                                now_epoch,
                            )?;
                            report.downloaded += 1;
                        }
                        Err(e) => {
                            report
                                .errors
                                .push(format!("Download {} failed: {e}", action.object_id));
                            page_ok = false;
                        }
                    }
                }
            }
        }

        if page_ok {
            cursor = store.set_cursor(page.next_cursor)?;
        } else {
            break;
        }
        if !page.has_more || page.changes.is_empty() {
            break;
        }
    }

    report.cursor = store.cursor()?;
    Ok(report)
}

fn apply_auth(req: ureq::Request, config: &WorkerConfig) -> ureq::Request {
    match config.auth_mode {
        AuthMode::ApiKey => req.set("X-API-Key", config.credential.trim()),
        AuthMode::Bearer => req.set("Authorization", &format!("Bearer {}", config.credential.trim())),
    }
}

fn send_with_redirect(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    config: &WorkerConfig,
    idempotency_key: Option<&str>,
    body: Option<&[u8]>,
) -> Result<u16, String> {
    let mut current_url = url.to_string();
    for _ in 0..3 {
        let mut req = apply_auth(agent.request(method, &current_url), config);
        if let Some(idem) = idempotency_key {
            req = req.set("X-Idempotency-Key", idem);
        }
        if body.is_some() {
            req = req.set("Content-Type", "application/octet-stream");
        }
        let result = match body {
            Some(bytes) => req.send_bytes(bytes),
            None => req.call(),
        };
        match result {
            Ok(resp) => return Ok(resp.status()),
            Err(ureq::Error::Status(307, resp)) => {
                if let Some(loc) = resp.header("Location") {
                    current_url = loc.to_string();
                    continue;
                }
                return Ok(307);
            }
            Err(ureq::Error::Status(code, _)) => return Ok(code),
            Err(ureq::Error::Transport(t)) => return Err(t.to_string()),
        }
    }
    Err("Too many 307 leader redirects".to_string())
}

fn fetch_json<T: for<'de> Deserialize<'de>>(
    agent: &ureq::Agent,
    url: &str,
    config: &WorkerConfig,
) -> Result<T, String> {
    let req = apply_auth(agent.get(url), config);
    match req.call() {
        Ok(resp) => {
            let mut buf = Vec::new();
            resp.into_reader()
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())?;
            serde_json::from_slice(&buf).map_err(|e| e.to_string())
        }
        Err(ureq::Error::Status(code, _)) => Err(format!("HTTP {code}")),
        Err(ureq::Error::Transport(t)) => Err(t.to_string()),
    }
}

fn download_verified(
    agent: &ureq::Agent,
    base_url: &str,
    config: &WorkerConfig,
    change: &RemoteChange,
    target_path: &Path,
) -> Result<(), SyncError> {
    let url = format!(
        "{base_url}/api/v1/objects?key={}",
        encode_query_component(&change.object_id)
    );
    let req = apply_auth(agent.get(&url), config);
    let resp = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => return Err(SyncError::Http(format!("HTTP {code}"))),
        Err(ureq::Error::Transport(t)) => return Err(SyncError::Http(t.to_string())),
    };
    let mut bytes = Vec::new();
    resp.into_reader().read_to_end(&mut bytes)?;
    let actual_sha = sha256_bytes(&bytes);
    if actual_sha != change.checksum_sha256 {
        return Err(SyncError::ChecksumMismatch {
            object_id: change.object_id.clone(),
            expected: change.checksum_sha256.clone(),
            actual: actual_sha,
        });
    }
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target_path.with_extension("vault-tmp");
    fs::write(&tmp, &bytes)?;
    fs::rename(&tmp, target_path)?;
    Ok(())
}

pub fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use tempfile::TempDir;

    struct MockState {
        objects: HashMap<String, Vec<u8>>,
        changes: Vec<RemoteChange>,
        last_idem_keys: Vec<String>,
        seq: i64,
        fail_writes: bool,
    }

    fn start_mock_server(state: Arc<Mutex<MockState>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let st = Arc::clone(&state);
                thread::spawn(move || handle_conn(stream, st));
            }
        });
        format!("http://{addr}")
    }

    fn handle_conn(mut stream: std::net::TcpStream, state: Arc<Mutex<MockState>>) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = vec![0u8; 65536];
        let mut total = 0usize;
        let header_end = loop {
            match stream.read(&mut buf[total..]) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    total += n;
                    if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    if total == buf.len() {
                        return;
                    }
                }
            }
        };
        let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = header_str.lines();
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_string();
        let path_q = parts.next().unwrap_or("/").to_string();
        let mut content_len = 0usize;
        let mut idem_key = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let lk = k.trim().to_ascii_lowercase();
                if lk == "content-length" {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                } else if lk == "x-idempotency-key" {
                    idem_key = Some(v.trim().to_string());
                }
            }
        }
        let body_start = header_end + 4;
        while total < body_start + content_len {
            match stream.read(&mut buf[total..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
        let body = buf[body_start..(body_start + content_len).min(total)].to_vec();
        let key = path_q
            .split('?')
            .nth(1)
            .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("key=")))
            .map(decode_pct)
            .unwrap_or_default();

        let (status, ctype, resp_body) = if path_q.starts_with("/api/v1/sync/changes") {
            let cursor = path_q
                .split('?')
                .nth(1)
                .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("cursor=")))
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let st = state.lock().unwrap();
            let filtered: Vec<&RemoteChange> =
                st.changes.iter().filter(|c| c.change_seq > cursor).collect();
            let next_c = filtered.last().map(|c| c.change_seq).unwrap_or(cursor);
            let json = serde_json::json!({
                "changes": filtered,
                "nextCursor": next_c,
                "hasMore": false
            })
            .to_string();
            ("200 OK", "application/json", json.into_bytes())
        } else if method == "PUT" {
            let mut st = state.lock().unwrap();
            if st.fail_writes {
                ("503 Service Unavailable", "text/plain", b"offline".to_vec())
            } else {
                if let Some(k) = idem_key {
                    st.last_idem_keys.push(k);
                }
                st.seq += 1;
                let seq = st.seq;
                let sha = sha256_bytes(&body);
                st.objects.insert(key.clone(), body.clone());
                st.changes.push(RemoteChange {
                    change_seq: seq,
                    object_id: key,
                    version: seq,
                    status: "ACTIVE".to_string(),
                    size_bytes: body.len() as i64,
                    checksum_sha256: sha,
                });
                ("201 Created", "application/json", b"{}".to_vec())
            }
        } else if method == "DELETE" {
            let mut st = state.lock().unwrap();
            if let Some(k) = idem_key {
                st.last_idem_keys.push(k);
            }
            st.seq += 1;
            let seq = st.seq;
            st.objects.remove(&key);
            st.changes.push(RemoteChange {
                change_seq: seq,
                object_id: key,
                version: seq,
                status: "TOMBSTONED".to_string(),
                size_bytes: 0,
                checksum_sha256: "TOMBSTONE".to_string(),
            });
            ("204 No Content", "text/plain", Vec::new())
        } else {
            let st = state.lock().unwrap();
            match st.objects.get(&key) {
                Some(b) => ("200 OK", "application/octet-stream", b.clone()),
                None => ("404 Not Found", "text/plain", b"missing".to_vec()),
            }
        };

        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(&resp_body);
        let _ = stream.flush();
    }

    fn decode_pct(s: &str) -> String {
        let mut out = Vec::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).to_string()
    }

    #[test]
    fn offline_outbox_retries_after_failure_with_idempotency_key() {
        let state = Arc::new(Mutex::new(MockState {
            objects: HashMap::new(),
            changes: Vec::new(),
            last_idem_keys: Vec::new(),
            seq: 0,
            fail_writes: true,
        }));
        let url = start_mock_server(Arc::clone(&state));
        let cfg = WorkerConfig {
            server_url: url,
            auth_mode: AuthMode::ApiKey,
            credential: "ephemeral-test-token".to_string(),
            timeout_secs: 5,
        };
        let dir = TempDir::new().unwrap();
        let f = dir.path().join("team-a/notes.txt");
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(&f, b"queued-offline").unwrap();

        let store = SyncStore::open_in_memory().unwrap();
        store.enqueue_put("team-a/notes.txt", &f, "idem-put-1", None).unwrap();

        let r1 = run_sync_cycle(&store, &cfg, dir.path(), 100).unwrap();
        assert_eq!(r1.uploaded, 0);
        assert_eq!(r1.errors.len(), 1);
        assert_eq!(store.status().unwrap().pending_uploads, 1);

        // Server recovers and retry succeeds after backoff window
        state.lock().unwrap().fail_writes = false;
        let r2 = run_sync_cycle(&store, &cfg, dir.path(), 110).unwrap();
        assert_eq!(r2.uploaded, 1);
        assert_eq!(store.status().unwrap().pending_uploads, 0);
        assert_eq!(state.lock().unwrap().last_idem_keys, vec!["idem-put-1"]);
    }

    #[test]
    fn two_devices_editing_offline_keeps_both_copies() {
        let state = Arc::new(Mutex::new(MockState {
            objects: HashMap::new(),
            changes: Vec::new(),
            last_idem_keys: Vec::new(),
            seq: 0,
            fail_writes: false,
        }));
        let url = start_mock_server(Arc::clone(&state));
        let cfg = WorkerConfig {
            server_url: url,
            auth_mode: AuthMode::Bearer,
            credential: "ephemeral-jwt".to_string(),
            timeout_secs: 5,
        };

        let dev_a = TempDir::new().unwrap();
        let dev_b = TempDir::new().unwrap();
        let store_a = SyncStore::open_in_memory().unwrap();
        let store_b = SyncStore::open_in_memory().unwrap();

        // Both devices start with v1
        let a_file = dev_a.path().join("team-a/spec.md");
        fs::create_dir_all(a_file.parent().unwrap()).unwrap();
        fs::write(&a_file, b"v1-shared").unwrap();
        store_a.enqueue_put("team-a/spec.md", &a_file, "idem-v1", None).unwrap();
        run_sync_cycle(&store_a, &cfg, dev_a.path(), 100).unwrap();
        run_sync_cycle(&store_b, &cfg, dev_b.path(), 100).unwrap();
        let b_file = dev_b.path().join("team-a/spec.md");
        assert_eq!(fs::read(&b_file).unwrap(), b"v1-shared");

        // Device A edits and syncs v2 while Device B edits locally offline
        fs::write(&a_file, b"v2-from-device-a").unwrap();
        store_a.enqueue_put("team-a/spec.md", &a_file, "idem-v2", None).unwrap();
        run_sync_cycle(&store_a, &cfg, dev_a.path(), 110).unwrap();

        fs::write(&b_file, b"v2-offline-device-b").unwrap();
        let rb = run_sync_cycle(&store_b, &cfg, dev_b.path(), 120).unwrap();
        assert_eq!(rb.conflicts_created, 1);
        assert_eq!(rb.downloaded, 1);

        // BOTH copies exist on Device B
        assert_eq!(fs::read(&b_file).unwrap(), b"v2-from-device-a");
        let conflicts = store_b.list_conflicts().unwrap();
        assert_eq!(conflicts.len(), 1);
        let backup = dev_b.path().join(&conflicts[0].backup_rel_path);
        assert_eq!(fs::read(&backup).unwrap(), b"v2-offline-device-b");
    }

    #[test]
    fn remote_tombstone_deletes_clean_and_keeps_dirty_conflict_copy() {
        let state = Arc::new(Mutex::new(MockState {
            objects: HashMap::new(),
            changes: Vec::new(),
            last_idem_keys: Vec::new(),
            seq: 0,
            fail_writes: false,
        }));
        let url = start_mock_server(Arc::clone(&state));
        let cfg = WorkerConfig {
            server_url: url,
            auth_mode: AuthMode::ApiKey,
            credential: "ephemeral-test-token".to_string(),
            timeout_secs: 5,
        };

        let dir = TempDir::new().unwrap();
        let store = SyncStore::open_in_memory().unwrap();
        let clean = dir.path().join("team-a/clean.txt");
        let dirty = dir.path().join("team-a/dirty.txt");
        fs::create_dir_all(clean.parent().unwrap()).unwrap();
        fs::write(&clean, b"clean-v1").unwrap();
        fs::write(&dirty, b"dirty-v1").unwrap();
        store.enqueue_put("team-a/clean.txt", &clean, "i1", None).unwrap();
        store.enqueue_put("team-a/dirty.txt", &dirty, "i2", None).unwrap();
        run_sync_cycle(&store, &cfg, dir.path(), 100).unwrap();

        // Simulate remote deletes and local offline edit on dirty.txt
        store.enqueue_delete("team-a/clean.txt", "d1").unwrap();
        store.enqueue_delete("team-a/dirty.txt", "d2").unwrap();
        fs::write(&dirty, b"unsaved-edit").unwrap();
        let rep = run_sync_cycle(&store, &cfg, dir.path(), 110).unwrap();
        assert_eq!(rep.deleted_remote, 2);
        assert_eq!(rep.deleted_local, 2);
        assert_eq!(rep.conflicts_created, 1);
        assert!(!clean.exists());
        assert!(!dirty.exists());
        let conflict = &store.list_conflicts().unwrap()[0];
        assert_eq!(
            fs::read(dir.path().join(&conflict.backup_rel_path)).unwrap(),
            b"unsaved-edit"
        );
    }
}
