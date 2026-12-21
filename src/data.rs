use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use fs4::FileExt;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::error::{AppError, Result};

#[derive(Debug, Default)]
struct InstallUrlState {
    loaded: bool,
    urls: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub struct DataDir {
    root: PathBuf,
    nodes_file: Option<PathBuf>,
    install_urls: Arc<StdMutex<InstallUrlState>>,
}

#[derive(Debug)]
pub struct InstanceLock {
    _file: File,
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // Lepas eksplisit: child proses yang baru di-fork dapat sempat mewarisi fd
        // sebelum exec menutupnya, sehingga penutupan fd saja menunda pelepasan lock.
        let _ = FileExt::unlock(&self._file);
    }
}

impl DataDir {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            nodes_file: None,
            install_urls: Arc::new(StdMutex::new(InstallUrlState::default())),
        }
    }

    pub fn set_nodes_file(&mut self, nodes_file: Option<PathBuf>) {
        self.nodes_file = nodes_file;
    }

    pub fn default_path() -> Result<PathBuf> {
        if let Some(path) = std::env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(path).join("earnappd"));
        }
        let home = std::env::var_os("HOME").ok_or_else(|| {
            AppError::Config(
                "HOME dan XDG_DATA_HOME tidak tersedia; gunakan --data-dir <DIR>".to_owned(),
            )
        })?;
        Ok(PathBuf::from(home).join(".local/share/earnappd"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn nodes_path(&self) -> PathBuf {
        match &self.nodes_file {
            Some(path) => path.clone(),
            None => self.root.join("nodes.txt"),
        }
    }

    pub fn proxies_path(&self) -> PathBuf {
        self.root.join("proxies.txt")
    }

    pub fn nodes_meta_path(&self) -> PathBuf {
        self.root.join("nodes_meta.json")
    }

    pub fn ensure(&self) -> Result<()> {
        std::fs::create_dir_all(&self.root)?;
        let mut permissions = std::fs::metadata(&self.root)?.permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o700);
        std::fs::set_permissions(&self.root, permissions)?;
        Ok(())
    }

    pub fn lock_path(&self) -> PathBuf {
        self.root.join(".earnappd.lock")
    }

    /// True bila proses lain sedang memegang lock instance di data dir ini.
    ///
    /// Probe portabel (flock/LockFileEx lewat fs4): lock otomatis dilepas kernel
    /// saat proses pemegang mati, sehingga tidak bergantung pada `/proc`.
    pub fn lock_held(&self) -> Result<bool> {
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.lock_path())
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        match FileExt::try_lock(&file) {
            Ok(()) => {
                let _ = FileExt::unlock(&file);
                Ok(false)
            }
            Err(fs4::TryLockError::WouldBlock) => Ok(true),
            Err(fs4::TryLockError::Error(error)) => Err(AppError::Data(format!(
                "probe lock {} gagal: {error}",
                self.root.display()
            ))),
        }
    }

    pub fn acquire_lock(&self) -> Result<InstanceLock> {
        self.ensure()?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(self.lock_path())?;
        if let Err(error) = FileExt::try_lock(&file) {
            return Err(match error {
                fs4::TryLockError::WouldBlock => AppError::Data(format!(
                    "instance lain memegang lock {}",
                    self.root.display()
                )),
                fs4::TryLockError::Error(error) => AppError::Data(format!(
                    "lock instance {} gagal: {error}",
                    self.root.display()
                )),
            });
        }
        Ok(InstanceLock { _file: file })
    }

    pub fn load_nodes(&self) -> Result<Vec<String>> {
        let path = self.nodes_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let content = std::fs::read_to_string(&path)?;
        let mut nodes = BTreeSet::new();
        for line in content
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            if !valid_uuid(line) {
                return Err(AppError::Data(format!(
                    "{} memuat UUID tidak valid",
                    path.display(),
                )));
            }
            nodes.insert(line.to_owned());
        }
        Ok(nodes.into_iter().collect())
    }

    pub fn save_nodes(&self, nodes: &[String]) -> Result<()> {
        if let Some(invalid) = nodes.iter().find(|node| !valid_uuid(node)) {
            return Err(AppError::Data(format!(
                "UUID tidak valid: {}",
                crate::obs::redact(invalid)
            )));
        }
        let mut unique = nodes
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        unique.sort();
        let mut body = unique.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        self.atomic_write(&self.nodes_path(), body.as_bytes())
    }

    fn lock_install_urls(&self) -> std::sync::MutexGuard<'_, InstallUrlState> {
        match self.install_urls.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Catat URL instalasi (paritas C `--new`): dedup terhadap isi yang ada,
    /// supaya restart/re-registrasi tidak menumpuk baris ganda.
    pub fn append_install_url(&self, uuid: &str) -> Result<()> {
        self.append_urls(std::iter::once(uuid))
    }

    /// Catat beberapa URL instalasi sekaligus: satu pembacaan cache dan satu
    /// fsync untuk seluruh batch.
    pub fn append_install_urls(&self, uuids: &[String]) -> Result<()> {
        self.append_urls(uuids.iter().map(String::as_str))
    }

    fn append_urls<'a>(&self, uuids: impl IntoIterator<Item = &'a str>) -> Result<()> {
        let mut lines = Vec::new();
        for uuid in uuids {
            if !valid_uuid(uuid) {
                return Err(AppError::Data("UUID instalasi tidak valid".to_owned()));
            }
            lines.push(format!("https://earnapp.com/r/{uuid}"));
        }
        if lines.is_empty() {
            return Ok(());
        }
        let path = self.root.join("new_node_urls.txt");
        let mut state = self.lock_install_urls();
        self.ensure()?;
        if !state.loaded {
            let existing = std::fs::read_to_string(&path).unwrap_or_default();
            state.urls = existing
                .lines()
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect();
            state.loaded = true;
        }
        let mut fresh = BTreeSet::new();
        for line in lines {
            if !state.urls.contains(&line) {
                fresh.insert(line);
            }
        }
        if fresh.is_empty() {
            return Ok(());
        }
        let write_result = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&path)?;
            for line in &fresh {
                writeln!(file, "{line}")?;
            }
            file.sync_all()?;
            Ok(())
        })();
        match write_result {
            Ok(()) => {
                state.urls.extend(fresh);
                Ok(())
            }
            Err(error) => {
                state.loaded = false;
                Err(error)
            }
        }
    }

    pub fn load_nodes_meta(&self) -> Result<RegistrationMeta> {
        let path = self.nodes_meta_path();
        if !path.exists() {
            return Ok(RegistrationMeta::default());
        }
        let bytes = std::fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save_nodes_meta(&self, meta: &RegistrationMeta) -> Result<()> {
        self.atomic_write(&self.nodes_meta_path(), &serde_json::to_vec(meta)?)
    }

    pub fn atomic_write(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        self.ensure()?;
        let temporary =
            path.with_extension(format!("tmp-{}-{}", std::process::id(), fastrand::u64(..)));
        let result = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)?;
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }
}

/// Masa berlaku bukti registrasi sukses per node (24 jam, ADR-0022).
pub const REGISTRATION_TTL: Duration = Duration::from_secs(86_400);

/// Metadata registrasi sukses (ADR-0022): uuid → epoch milidetik.
///
/// Terpisah dari `nodes.txt` (format kompatibel C: satu UUID per baris) dan
/// hanya ditulis saat registrasi benar-benar sukses HTTP 200. Sidecar ini
/// adalah satu-satunya bukti persistensi registrasi per node setelah konsep
/// daemon/`state.json` dihapus.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct RegistrationMeta {
    #[serde(default)]
    pub registered: BTreeMap<String, u64>,
}

/// Pandangan in-memory [`RegistrationMeta`] dengan lock.
///
/// Kegagalan tulis disk tidak membatalkan worker (best-effort); pemanggil
/// cukup mencatat warning — state in-memory sudah benar dan akan catch up
/// pada `mark` berikutnya.
struct RegState {
    registered: BTreeMap<String, u64>,
    generation: u64,
    persisted_generation: u64,
}

#[derive(Clone)]
pub struct RegBook {
    data_dir: DataDir,
    inner: Arc<StdMutex<RegState>>,
    write_lock: Arc<AsyncMutex<()>>,
    max_age: Duration,
}

impl RegBook {
    /// Muat dari sidecar. File hilang = kosong (bukan error); file rusak =
    /// error, dan pemanggil memutuskan warn + mulai kosong (registrasi ulang
    /// semua node terpace).
    pub async fn load(data_dir: &DataDir, max_age: Duration) -> Result<Self> {
        let meta = data_dir.load_nodes_meta()?;
        Ok(Self::with_registered(data_dir, meta.registered, max_age))
    }

    /// RegBook kosong tanpa membaca disk (fallback sidecar rusak).
    pub fn empty(data_dir: &DataDir, max_age: Duration) -> Self {
        Self::with_registered(data_dir, BTreeMap::new(), max_age)
    }

    fn with_registered(
        data_dir: &DataDir,
        registered: BTreeMap<String, u64>,
        max_age: Duration,
    ) -> Self {
        Self {
            data_dir: data_dir.clone(),
            inner: Arc::new(StdMutex::new(RegState {
                registered,
                generation: 0,
                persisted_generation: 0,
            })),
            write_lock: Arc::new(AsyncMutex::new(())),
            max_age,
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, RegState> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Epoch ms registrasi sukses terakhir untuk `uuid` (`None` bila tidak ada).
    pub async fn last_registered(&self, uuid: &str) -> Option<u64> {
        let state = self.lock_state();
        state.registered.get(uuid).copied()
    }

    /// True bila uuid sudah berhasil diregistrasi kurang dari `max_age` lalu.
    pub async fn is_fresh(&self, uuid: &str) -> bool {
        let registered = {
            let state = self.lock_state();
            state.registered.get(uuid).copied()
        };
        registered.is_some_and(|registered| {
            epoch_ms().saturating_sub(registered) < self.max_age.as_millis() as u64
        })
    }

    /// Catat registrasi sukses. Snapshot diambil singkat di bawah mutex sinkron,
    /// lalu ditulis ke disk lewat blocking task dengan serialisasi penulis agar
    /// state in-memory dan file tidak pernah tertinggal.
    pub async fn mark(&self, uuid: &str) -> Result<()> {
        {
            let mut state = self.lock_state();
            state.registered.insert(uuid.to_owned(), epoch_ms());
            state.generation = state.generation.wrapping_add(1);
        }
        self.persist().await
    }

    /// Hapus info kesegaran (mis. server menolak node dengan
    /// `tunnel_init_decline`) supaya sesi berikutnya registrasi ulang terpace.
    pub async fn invalidate(&self, uuid: &str) -> Result<()> {
        {
            let mut state = self.lock_state();
            state.registered.remove(uuid);
            state.generation = state.generation.wrapping_add(1);
        }
        self.persist().await
    }

    async fn persist(&self) -> Result<()> {
        let _writer = self.write_lock.lock().await;
        let (generation, registered) = {
            let state = self.lock_state();
            if state.persisted_generation >= state.generation {
                return Ok(());
            }
            (state.generation, state.registered.clone())
        };
        let data_dir = self.data_dir.clone();
        let meta = RegistrationMeta { registered };
        let result = tokio::task::spawn_blocking(move || data_dir.save_nodes_meta(&meta))
            .await
            .map_err(|error| AppError::Runtime(format!("tulis nodes_meta gagal: {error}")))?;
        if result.is_ok() {
            let mut state = self.lock_state();
            state.persisted_generation = state.persisted_generation.max(generation);
        }
        result
    }
}

fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

pub fn valid_uuid(uuid: &str) -> bool {
    uuid.len() == 41
        && uuid.starts_with("sdk-node-")
        && uuid
            .as_bytes()
            .get(9..)
            .is_some_and(|suffix| suffix.len() == 32 && suffix.iter().all(u8::is_ascii_hexdigit))
}

pub fn new_uuid() -> Result<String> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|error| AppError::Runtime(error.to_string()))?;
    let mut uuid = String::from("sdk-node-");
    for byte in random {
        use std::fmt::Write as _;
        write!(uuid, "{byte:02x}").map_err(|error| AppError::Runtime(error.to_string()))?;
    }
    Ok(uuid)
}

#[cfg(test)]
mod tests {
    use super::{new_uuid, valid_uuid, DataDir, RegBook, RegistrationMeta};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    fn temporary_dir() -> DataDir {
        let path = std::env::temp_dir().join(format!(
            "earnappd-test-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        DataDir::new(path)
    }

    #[test]
    fn uuid_baru_punya_format_wire_yang_tepat() {
        for _ in 0..1000 {
            assert!(valid_uuid(&new_uuid().expect("uuid")));
        }
    }

    #[test]
    fn registry_diduplikasi_dan_ditulis_atomik() {
        let dir = temporary_dir();
        let uuid = new_uuid().expect("uuid");
        dir.save_nodes(&[uuid.clone(), uuid.clone()]).expect("save");
        assert_eq!(dir.load_nodes().expect("load"), vec![uuid]);
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(dir.nodes_path())
                .expect("metadata")
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }

    #[test]
    fn nodes_file_eksternal_dipakai_baca_tulis() {
        let dir = temporary_dir();
        let external = std::env::temp_dir().join(format!(
            "earnappd-nodes-{}-{}.txt",
            std::process::id(),
            fastrand::u64(..)
        ));
        let mut scoped = dir.clone();
        scoped.set_nodes_file(Some(external.clone()));
        let uuid = new_uuid().expect("uuid");
        scoped
            .save_nodes(std::slice::from_ref(&uuid))
            .expect("save");
        assert_eq!(scoped.load_nodes().expect("load"), vec![uuid]);
        assert!(!dir.root().join("nodes.txt").exists());
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&external)
                .expect("metadata")
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_file(&external).expect("cleanup file");
        std::fs::remove_dir_all(dir.root()).expect("cleanup dir");
    }

    #[test]
    fn lock_kedua_ditolak_dan_lock_pulih_setelah_drop() {
        let dir = temporary_dir();
        let first = dir.acquire_lock().expect("first lock");
        assert!(dir.acquire_lock().is_err());
        drop(first);
        let second = dir.acquire_lock().expect("second lock");
        drop(second);
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }

    #[test]
    fn lock_held_jujur_sebelum_sesudah_dan_file_hilang() {
        let dir = temporary_dir();
        assert!(!dir.lock_held().expect("probe tanpa file"));
        let lock = dir.acquire_lock().expect("lock");
        assert!(dir.lock_held().expect("probe terpegang"));
        drop(lock);
        assert!(!dir.lock_held().expect("probe lepas"));
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }

    #[tokio::test]
    async fn regbook_mark_lalu_fresh_dan_invalidate_menghapus() {
        let dir = temporary_dir();
        let book = RegBook::load(&dir, Duration::from_secs(86_400))
            .await
            .expect("load");
        let uuid = new_uuid().expect("uuid");
        assert!(!book.is_fresh(&uuid).await);
        book.mark(&uuid).await.expect("mark");
        assert!(book.is_fresh(&uuid).await);
        book.invalidate(&uuid).await.expect("invalidate");
        assert!(!book.is_fresh(&uuid).await);
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }

    #[tokio::test]
    async fn regbook_timestamp_lama_tidak_fresh() {
        let dir = temporary_dir();
        let uuid = new_uuid().expect("uuid");
        let meta = RegistrationMeta {
            registered: [(uuid.clone(), 1_u64)].into_iter().collect(),
        };
        dir.save_nodes_meta(&meta).expect("save meta");
        let book = RegBook::load(&dir, Duration::from_secs(86_400))
            .await
            .expect("load");
        assert!(!book.is_fresh(&uuid).await);
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }

    #[tokio::test]
    async fn regbook_meta_tertulis_0600_dan_valid() {
        let dir = temporary_dir();
        let book = RegBook::load(&dir, Duration::from_secs(60))
            .await
            .expect("load");
        let uuid = new_uuid().expect("uuid");
        book.mark(&uuid).await.expect("mark");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(dir.nodes_meta_path())
                .expect("metadata")
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        let raw: RegistrationMeta =
            serde_json::from_slice(&std::fs::read(dir.nodes_meta_path()).expect("read"))
                .expect("json");
        assert!(raw.registered.contains_key(&uuid));
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }

    #[tokio::test]
    async fn regbook_last_registered_kosong_ada_dan_invalidate() {
        let dir = temporary_dir();
        let book = RegBook::load(&dir, Duration::from_secs(60))
            .await
            .expect("load");
        let uuid = new_uuid().expect("uuid");
        assert!(book.last_registered(&uuid).await.is_none());
        book.mark(&uuid).await.expect("mark");
        assert!(book.last_registered(&uuid).await.is_some());
        book.invalidate(&uuid).await.expect("invalidate");
        assert!(book.last_registered(&uuid).await.is_none());
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }

    #[test]
    fn install_url_dedup_lalu_0600() {
        let dir = temporary_dir();
        let uuid = new_uuid().expect("uuid");
        dir.append_install_url(&uuid).expect("append 1");
        dir.append_install_url(&uuid).expect("append 2 duplikat");
        let path = dir.root().join("new_node_urls.txt");
        let content = std::fs::read_to_string(&path).expect("read");
        assert_eq!(content.lines().count(), 1);
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).expect("metadata").permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }

    #[tokio::test]
    async fn regbook_mark_konkuren_tidak_hilang() {
        let dir = temporary_dir();
        let book = Arc::new(
            RegBook::load(&dir, Duration::from_secs(60))
                .await
                .expect("load"),
        );
        let mut tasks = Vec::new();
        for index in 0..16 {
            let book = Arc::clone(&book);
            tasks.push(tokio::spawn(async move {
                let uuid = format!("sdk-node-{index:032x}");
                book.mark(&uuid).await.expect("mark");
            }));
        }
        for task in tasks {
            task.await.expect("task");
        }
        for index in 0..16 {
            let uuid = format!("sdk-node-{index:032x}");
            assert!(book.is_fresh(&uuid).await, "uuid index {index} harus fresh");
        }
        let meta = dir.load_nodes_meta().expect("meta di disk");
        assert_eq!(meta.registered.len(), 16);
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }
    #[tokio::test]
    async fn regbook_mark_dan_invalidate_konkuren_sinkron_dengan_disk() {
        let dir = temporary_dir();
        let book = Arc::new(
            RegBook::load(&dir, Duration::from_secs(60))
                .await
                .expect("load"),
        );
        let mut tasks = Vec::new();
        for index in 0..16 {
            let book = Arc::clone(&book);
            tasks.push(tokio::spawn(async move {
                let kept = format!("sdk-node-{index:032x}");
                let removed = format!("sdk-node-{:032x}", index + 100);
                book.mark(&kept).await.expect("mark");
                book.mark(&removed).await.expect("mark sementara");
                book.invalidate(&removed).await.expect("invalidate");
            }));
        }
        for task in tasks {
            task.await.expect("task");
        }
        let meta = dir.load_nodes_meta().expect("meta di disk");
        for index in 0..16 {
            let kept = format!("sdk-node-{index:032x}");
            let removed = format!("sdk-node-{:032x}", index + 100);
            assert!(book.is_fresh(&kept).await);
            assert!(meta.registered.contains_key(&kept));
            assert!(book.last_registered(&removed).await.is_none());
            assert!(!meta.registered.contains_key(&removed));
        }
        assert_eq!(meta.registered.len(), 16);
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }

}
