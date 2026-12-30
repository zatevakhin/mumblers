//! Single-writer managed directory. Never serialize live sessions or plaintext credentials.
#[cfg(feature = "managed")]
use mumblers_storage::{redb::Database, Snapshot};
use prost::Message;
use ring::pbkdf2;
use std::sync::Arc;
#[cfg(feature = "managed")]
use std::{
    fs::{self, OpenOptions},
    path::PathBuf,
};
use std::{io, num::NonZeroU32, path::Path};
use tokio::sync::oneshot;
type Ban = crate::proto::mumble::ban_list::BanEntry;

#[derive(Clone, PartialEq, Message)]
pub(super) struct Account {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(bytes, tag = "3")]
    pub cert: Vec<u8>,
    #[prost(bytes, tag = "4")]
    salt: Vec<u8>,
    #[prost(bytes, tag = "5")]
    verifier: Vec<u8>,
    #[prost(string, optional, tag = "6")]
    pub comment: Option<String>,
    #[prost(bytes, optional, tag = "7")]
    pub texture: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "8")]
    pub last_channel: Option<u32>,
    #[prost(string, optional, tag = "9")]
    pub seen: Option<String>,
}
#[derive(Clone, Default)]
pub(super) struct Directory {
    pub next_id: u32,
    pub accounts: Vec<Arc<Account>>,
    pub bans: Vec<Ban>,
    #[cfg(feature = "managed")]
    pub layout: Arc<Layout>,
}
#[cfg(feature = "managed")]
#[derive(Clone, Default)]
pub(super) struct Layout {
    pub header: mumblers_storage::Header,
    pub rooms: std::collections::BTreeMap<u32, mumblers_storage::Room>,
}
impl Directory {
    pub fn find(&self, name: &str) -> Option<&Account> {
        self.accounts
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(name))
            .map(Arc::as_ref)
    }
    pub fn by_id(&mut self, id: u32) -> Option<&mut Account> {
        self.accounts
            .iter_mut()
            .find(|a| a.id == id)
            .map(Arc::make_mut)
    }
}
pub(super) fn now() -> String {
    let t = time::OffsetDateTime::now_utc();
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        t.date(),
        t.hour(),
        t.minute(),
        t.second()
    )
}
const ROUNDS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
impl Account {
    pub fn member(id: u32, name: String, cert: Vec<u8>) -> Self {
        Self {
            id,
            name,
            cert,
            ..Default::default()
        }
    }
    pub async fn verify(
        &self,
        password: Option<&str>,
        cert: &[u8],
    ) -> Result<(), crate::proto::mumble::reject::RejectType> {
        use crate::proto::mumble::reject::RejectType::*;
        if !self.cert.is_empty() {
            return if cert.is_empty() {
                Err(NoCertificate)
            } else if self.cert == cert {
                Ok(())
            } else {
                Err(WrongUserPw)
            };
        }
        let password = password.ok_or(WrongUserPw)?.to_owned();
        let (salt, expected) = (self.salt.clone(), self.verifier.clone());
        tokio::task::spawn_blocking(move || {
            pbkdf2::verify(
                pbkdf2::PBKDF2_HMAC_SHA256,
                ROUNDS,
                &salt,
                password.as_bytes(),
                &expected,
            )
            .map_err(|_| WrongUserPw)
        })
        .await
        .map_err(|_| AuthenticatorFail)?
    }
}

type Job = (Directory, oneshot::Sender<io::Result<Directory>>);
pub(super) struct Store {
    pub data: Directory,
    pub writer: std::sync::mpsc::Sender<Job>,
    pub closed: oneshot::Receiver<()>,
}
impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store(redacted)")
    }
}
#[cfg(feature = "managed")]
fn private(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_symlink() {
        return Err(io::Error::other("managed path is a symlink"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::other("managed storage must be private"));
        }
    }
    Ok(())
}
#[cfg(feature = "managed")]
type Disk = mumblers_storage::Store<Account, Ban>;
#[cfg(feature = "managed")]
fn invalid() -> io::Error {
    io::Error::other("managed database unavailable, busy or incompatible")
}

#[cfg(feature = "managed")]
fn path(dir: &Path) -> io::Result<PathBuf> {
    private(dir)?;
    if dir.join("directory.pb").try_exists()? {
        return Err(io::Error::other("legacy directory: use a new location"));
    }
    let file = dir.join("managed.redb");
    private(&file)?;
    Ok(file)
}
#[cfg(feature = "managed")]
fn load(dir: &Path) -> io::Result<(Disk, Directory)> {
    let db = Database::open(path(dir)?).map_err(|_| invalid())?;
    let disk = Disk::open(db).map_err(|_| invalid())?;
    let snapshot = disk.current();
    let mut names = std::collections::HashSet::new();
    for (&id, a) in &snapshot.accounts {
        if a.id != id
            || id >= snapshot.header.next_account
            || a.name.is_empty()
            || !names.insert(a.name.to_ascii_lowercase())
            || (id == 0 && (!a.cert.is_empty() || a.salt.len() != 16 || a.verifier.len() != 32))
            || (id != 0 && a.cert.len() != 32)
        {
            return Err(invalid());
        }
    }
    let data = Directory {
        next_id: snapshot.header.next_account,
        accounts: snapshot.accounts.values().cloned().map(Arc::new).collect(),
        bans: snapshot.bans.values().cloned().collect(),
        layout: Arc::new(Layout {
            header: snapshot.header.clone(),
            rooms: snapshot.rooms.clone(),
        }),
    };
    Ok((disk, data))
}
#[cfg(feature = "managed")]
fn write(disk: &mut Disk, data: &Directory) -> io::Result<()> {
    let mut header = data.layout.header.clone();
    header.next_account = data.next_id;
    disk.commit(Snapshot {
        header,
        accounts: data
            .accounts
            .iter()
            .map(|a| (a.id, a.as_ref().clone()))
            .collect(),
        rooms: data.layout.rooms.clone(),
        bans: data
            .bans
            .iter()
            .enumerate()
            .map(|(i, b)| (i as u32, b.clone()))
            .collect(),
    })
    .map_err(|_| invalid())
}
impl Store {
    #[cfg(not(feature = "managed"))]
    pub fn open(_: &Path) -> io::Result<Self> {
        Err(io::Error::other("managed feature disabled"))
    }
    #[cfg(feature = "managed")]
    pub fn open(
        dir: &Path,
        init: impl FnOnce(&mut Directory) -> io::Result<bool>,
    ) -> io::Result<Self> {
        let (mut disk, mut data) = load(dir)?;
        if init(&mut data)? {
            write(&mut disk, &data)?;
        }
        let dir = dir.to_owned();
        let (writer, work) = std::sync::mpsc::channel::<Job>();
        let (done, closed) = oneshot::channel();
        // Exclusive native owner: commit, checkpoint and final close never run on Tokio workers.
        std::thread::Builder::new()
            .name("managed-storage".into())
            .spawn(move || {
                for (next, reply) in work {
                    let result = path(&dir)
                        .and_then(|_| write(&mut disk, &next))
                        .map(|_| next);
                    if reply.send(result).is_err() {
                        break;
                    }
                }
                drop(disk);
                let _ = done.send(());
            })?;
        Ok(Self {
            data,
            writer,
            closed,
        })
    }
}
#[cfg(feature = "managed")]
/// Initialize an empty directory or explicitly rotate the protected owner's password offline.
pub fn bootstrap(dir: &Path, name: &str, password: &str, rotate: bool) -> io::Result<()> {
    if name.is_empty()
        || name.trim() != name
        || name.chars().any(char::is_control)
        || password.len() < 12
    {
        return Err(io::Error::other(
            "invalid owner name or password shorter than 12 bytes",
        ));
    }
    let (disk, mut data) = if rotate {
        let (disk, data) = load(dir)?;
        (Some(disk), data)
    } else {
        (
            None,
            Directory {
                next_id: 1_000_000,
                accounts: vec![Arc::new(Account {
                    name: name.into(),
                    ..Default::default()
                })],
                ..Default::default()
            },
        )
    };
    let owner = Arc::make_mut(&mut data.accounts[0]);
    if owner.name != name {
        return Err(io::Error::other("owner name mismatch"));
    }
    owner.salt = rand::random::<[u8; 16]>().to_vec();
    owner.verifier = vec![0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        ROUNDS,
        &owner.salt,
        password.as_bytes(),
        &mut owner.verifier,
    );
    if let Some(mut disk) = disk {
        return write(&mut disk, &data);
    }
    let mut builder = fs::DirBuilder::new();
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        builder.mode(0o700);
        options.mode(0o600);
    }
    builder.create(dir)?;
    let file = options
        .read(true)
        .write(true)
        .create_new(true)
        .open(dir.join("managed.redb"))?;
    let db = Database::builder()
        .create_file(file)
        .map_err(|_| invalid())?;
    Disk::create(
        db,
        Snapshot::new(Arc::unwrap_or_clone(data.accounts.remove(0)), data.next_id),
    )
    .map_err(|_| invalid())?;
    Ok(())
}
