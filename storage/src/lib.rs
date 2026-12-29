//! Versioned managed records. Filesystem selection and credential handling belong to callers.
use prost::Message;
pub use redb::{self, StorageBackend};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use std::{collections::BTreeMap, error::Error};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const VERSION: u32 = 1;
const HEADER: TableDefinition<u32, &[u8]> = TableDefinition::new("metadata");
const USERS: TableDefinition<u32, &[u8]> = TableDefinition::new("accounts");
const ROOMS: TableDefinition<u32, &[u8]> = TableDefinition::new("channels");
const BANS: TableDefinition<u32, &[u8]> = TableDefinition::new("bans");

#[derive(Clone, PartialEq, Message)]
pub struct Header {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(uint32, tag = "2")]
    pub next_account: u32,
    #[prost(uint32, tag = "3")]
    pub next_room: u32,
    #[prost(uint32, tag = "4")]
    pub default_room: u32,
    /// Editable ServerConfig fields only; absence means not seeded yet.
    #[prost(bytes, optional, tag = "5")]
    pub policy: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, Message)]
pub struct Room {
    #[prost(bytes, tag = "1")]
    pub channel: Vec<u8>,
    #[prost(bytes, optional, tag = "2")]
    pub acl: Option<Vec<u8>>,
    #[prost(uint32, repeated, tag = "3")]
    pub links: Vec<u32>,
    #[prost(string, optional, tag = "4")]
    pub seed_path: Option<String>,
    #[prost(message, repeated, tag = "5")]
    pub rules: Vec<Rule>,
}
#[derive(Clone, PartialEq, Message)]
pub struct Rule {
    #[prost(string, optional, tag = "1")]
    pub group: Option<String>,
    #[prost(uint32, tag = "2")]
    pub allow: u32,
    #[prost(uint32, tag = "3")]
    pub deny: u32,
}
/// Account and ban types are supplied by the caller's protobuf model.
#[derive(Clone)]
pub struct Snapshot<A, B> {
    pub header: Header,
    pub accounts: BTreeMap<u32, A>,
    pub rooms: BTreeMap<u32, Room>,
    pub bans: BTreeMap<u32, B>,
}
impl<A, B> Snapshot<A, B> {
    pub fn new(owner: A, next_account: u32) -> Self {
        Self {
            header: Header {
                version: VERSION,
                next_account,
                ..Default::default()
            },
            accounts: BTreeMap::from([(0, owner)]),
            rooms: BTreeMap::new(),
            bans: BTreeMap::new(),
        }
    }
}

pub struct Store<A, B> {
    db: Database,
    current: Snapshot<A, B>,
}
impl<A: Message + Default + PartialEq, B: Message + Default + PartialEq> Store<A, B> {
    pub fn create(db: Database, initial: Snapshot<A, B>) -> Result<Self> {
        if db.begin_read()?.list_tables()?.next().is_some() {
            return Err("nonempty database".into());
        }
        Self::write(&db, None, &initial)?;
        Ok(Self {
            db,
            current: initial,
        })
    }
    pub fn open(db: Database) -> Result<Self> {
        let tx = db.begin_read()?;
        let header = Header::decode(
            tx.open_table(HEADER)?
                .get(0)?
                .ok_or("missing header")?
                .value(),
        )?;
        if header.version != VERSION {
            return Err("unsupported storage version".into());
        }
        let current = Snapshot {
            header,
            accounts: read(&tx, USERS)?,
            rooms: read(&tx, ROOMS)?,
            bans: read(&tx, BANS)?,
        };
        if !current.accounts.contains_key(&0) {
            return Err("missing owner".into());
        }
        Ok(Self { db, current })
    }
    pub fn current(&self) -> &Snapshot<A, B> {
        &self.current
    }
    pub fn commit(&mut self, next: Snapshot<A, B>) -> Result<()> {
        Self::write(&self.db, Some(&self.current), &next)?;
        self.current = next;
        Ok(())
    }
    fn write(db: &Database, old: Option<&Snapshot<A, B>>, new: &Snapshot<A, B>) -> Result<()> {
        if new.header.version != VERSION || !new.accounts.contains_key(&0) {
            return Err("invalid directory".into());
        }
        let tx = db.begin_write()?;
        if old.map(|s| &s.header) != Some(&new.header) {
            tx.open_table(HEADER)?
                .insert(0, new.header.encode_to_vec().as_slice())?;
        }
        update(&tx, USERS, old.map(|s| &s.accounts), &new.accounts)?;
        update(&tx, ROOMS, old.map(|s| &s.rooms), &new.rooms)?;
        update(&tx, BANS, old.map(|s| &s.bans), &new.bans)?;
        tx.commit()?;
        Ok(())
    }
}
fn read<T: Message + Default>(
    tx: &redb::ReadTransaction,
    def: TableDefinition<u32, &[u8]>,
) -> Result<BTreeMap<u32, T>> {
    let mut rows = BTreeMap::new();
    for entry in tx.open_table(def)?.iter()? {
        let (k, v) = entry?;
        rows.insert(k.value(), T::decode(v.value())?);
    }
    Ok(rows)
}
fn update<T: Message + PartialEq>(
    tx: &redb::WriteTransaction,
    def: TableDefinition<u32, &[u8]>,
    old: Option<&BTreeMap<u32, T>>,
    new: &BTreeMap<u32, T>,
) -> Result<()> {
    let mut table = tx.open_table(def)?;
    if let Some(rows) = old {
        for id in rows.keys().filter(|k| !new.contains_key(k)) {
            table.remove(*id)?;
        }
    }
    for (&id, value) in new {
        if old.and_then(|rows| rows.get(&id)) != Some(value) {
            table.insert(id, value.encode_to_vec().as_slice())?;
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
    };

    #[derive(Debug, Clone)]
    struct TestBackend {
        bytes: Arc<redb::backends::InMemoryBackend>,
        fail: Arc<AtomicBool>,
    }
    impl StorageBackend for TestBackend {
        fn len(&self) -> io::Result<u64> {
            self.bytes.len()
        }
        fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            self.bytes.read(offset, out)
        }
        fn set_len(&self, len: u64) -> io::Result<()> {
            self.bytes.set_len(len)
        }
        fn sync_data(&self) -> io::Result<()> {
            self.bytes.sync_data()
        }
        fn write(&self, offset: u64, bytes: &[u8]) -> io::Result<()> {
            if self.fail.load(Ordering::Relaxed) {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            self.bytes.write(offset, bytes)
        }
    }
    #[test]
    fn failed_write_recovers_last_commit() -> Result<()> {
        let backend = TestBackend {
            bytes: Arc::new(redb::backends::InMemoryBackend::new()),
            fail: Arc::new(AtomicBool::new(false)),
        };
        let db = Database::builder().create_with_backend(backend.clone())?;
        let mut store = Store::<String, String>::create(db, Snapshot::new("owner".into(), 1))?;
        let mut next = store.current().clone();
        next.header.next_account = 2;
        next.accounts.insert(1, "pending".into());
        next.bans.insert(0, "pending".into());
        backend.fail.store(true, Ordering::Relaxed);
        assert!(store.commit(next).is_err());
        assert_eq!(store.current().header.next_account, 1);
        drop(store);
        backend.fail.store(false, Ordering::Relaxed);
        let db = Database::builder().create_with_backend(backend)?;
        let recovered = Store::<String, String>::open(db)?;
        assert_eq!(recovered.current().header.next_account, 1);
        assert_eq!(recovered.current().accounts.len(), 1);
        assert!(recovered.current().bans.is_empty());
        Ok(())
    }
    #[test]
    fn refuse_unknown_schema() -> Result<()> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let store = Store::<String, String>::create(db, Snapshot::new("owner".into(), 1))?;
        let tx = store.db.begin_write()?;
        let header = Header {
            version: VERSION + 1,
            ..Default::default()
        };
        tx.open_table(HEADER)?
            .insert(0, header.encode_to_vec().as_slice())?;
        tx.commit()?;
        assert!(Store::<String, String>::open(store.db).is_err());
        Ok(())
    }
    #[test]
    fn memory_commit_and_abort() -> Result<()> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let mut store = Store::<String, String>::create(db, Snapshot::new("owner".into(), 1))?;
        let mut next = store.current().clone();
        next.rooms.insert(
            7,
            Room {
                channel: vec![8, 7],
                ..Default::default()
            },
        );
        next.bans.insert(0, "ban".into());
        store.commit(next)?;
        let tx = store.db.begin_write()?;
        tx.open_table(ROOMS)?.remove(7)?;
        tx.open_table(USERS)?.remove(0)?;
        tx.abort()?;
        let store = Store::<String, String>::open(store.db)?;
        assert_eq!(store.current().rooms[&7].channel, [8, 7]);
        assert_eq!(store.current().accounts[&0], "owner");
        assert_eq!(store.current().bans[&0], "ban");
        Ok(())
    }
}
