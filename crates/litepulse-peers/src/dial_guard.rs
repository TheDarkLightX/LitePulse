use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    num::NonZeroU64,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

// A decimal u64 uses at most 20 digits. A one-byte append is one reservation.
const DIGITS: usize = 20;
const HEADER: usize = DIGITS + 1;
const RESERVATION: u8 = b'+';

struct Journal {
    file: Mutex<File>,
    limit: NonZeroU64,
    exhausted: AtomicBool,
}

/// A shared, append-only TCP attempt budget. Cooperating processes lock the
/// journal itself exclusively, append one `+` and sync it before opening a
/// socket. The first line is the hard limit as 20 zero-padded decimal digits.
/// The journal must stay at the same inode until all participants exit.
#[derive(Clone)]
pub struct DialGuard(Arc<Journal>);

impl DialGuard {
    pub fn create_new(path: impl AsRef<Path>, limit: NonZeroU64) -> io::Result<Self> {
        let mut file = journal_options().create_new(true).open(path)?;
        file.try_lock()?;
        writeln!(file, "{:0DIGITS$}", limit.get())?;
        file.sync_all()?;
        file.unlock()?;
        Ok(Self::new(file, limit, 0))
    }

    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let mut file = journal_options().open(path)?;
        file.try_lock()?;
        let mut header = [0; HEADER];
        file.read_exact(&mut header)?;
        let limit = std::str::from_utf8(&header[..DIGITS])
            .ok()
            .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|text| text.parse::<NonZeroU64>().ok())
            .filter(|_| header[DIGITS] == b'\n')
            .ok_or_else(invalid_journal)?;
        let used = used_reservations(&file, limit)?;
        for byte in io::BufReader::new(&mut file).bytes() {
            if byte? != RESERVATION {
                return Err(invalid_journal());
            }
        }
        file.unlock()?;
        Ok(Self::new(file, limit, used))
    }

    fn new(file: File, limit: NonZeroU64, used: u64) -> Self {
        Self(Arc::new(Journal {
            file: Mutex::new(file),
            limit,
            exhausted: AtomicBool::new(used == limit.get()),
        }))
    }

    pub fn exhausted(&self) -> bool {
        self.0.exhausted.load(Ordering::Relaxed)
    }

    /// Reserve before the socket exists. On a lock, I/O or cap failure, the
    /// caller must refuse the dial. A failed dial still consumes a reservation.
    pub fn reserve(&self) -> io::Result<()> {
        let mut file = self
            .0
            .file
            .lock()
            .map_err(|_| io::Error::other("TCP dial journal unavailable"))?;
        file.try_lock()?;
        let result = (|| {
            let used = used_reservations(&file, self.0.limit)?;
            if used == self.0.limit.get() {
                self.0.exhausted.store(true, Ordering::Relaxed);
                return Err(io::Error::other("shared TCP dial budget exhausted"));
            }
            file.seek(SeekFrom::End(0))?;
            file.write_all(&[RESERVATION])?;
            file.sync_data()?;
            if used + 1 == self.0.limit.get() {
                self.0.exhausted.store(true, Ordering::Relaxed);
            }
            Ok(())
        })();
        let unlock = file.unlock();
        result.and(unlock)
    }
}

fn journal_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
}

fn used_reservations(file: &File, limit: NonZeroU64) -> io::Result<u64> {
    let info = file.metadata()?;
    info.is_file()
        .then(|| info.len().checked_sub(HEADER as u64))
        .flatten()
        .filter(|&used| used <= limit.get())
        .ok_or_else(invalid_journal)
}

fn invalid_journal() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid TCP dial journal")
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf, sync::Barrier, thread};

    use super::*;

    struct TestJournal(PathBuf);

    impl TestJournal {
        fn path(suffix: &str) -> Self {
            Self(
                std::env::temp_dir()
                    .join(format!("litepulse-dial-{}-{suffix}", std::process::id())),
            )
        }
    }

    impl Drop for TestJournal {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn independent_handles_share_the_exact_durable_boundary() {
        let journal = TestJournal::path("shared");
        let first = DialGuard::create_new(&journal.0, NonZeroU64::MIN).unwrap();
        let second = DialGuard::open(&journal.0).unwrap();
        let gate = Barrier::new(2);
        let successes = thread::scope(|scope| {
            let gate = &gate;
            let threads = [first, second].map(|guard| {
                scope.spawn(move || {
                    gate.wait();
                    loop {
                        match guard.reserve() {
                            Ok(()) => break 1,
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                thread::yield_now();
                            }
                            Err(_) => break 0,
                        }
                    }
                })
            });
            threads
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .sum::<u64>()
        });
        assert_eq!(successes, 1);
        let reopened = DialGuard::open(&journal.0).unwrap();
        assert!(reopened.exhausted());
        assert!(reopened.reserve().is_err());
        assert_eq!(fs::metadata(&journal.0).unwrap().len(), HEADER as u64 + 1);
    }

    #[test]
    fn damaged_journal_refuses_to_open() {
        let journal = TestJournal::path("damaged");
        let mut file = journal_options().create_new(true).open(&journal.0).unwrap();
        writeln!(file, "{:0DIGITS$}", NonZeroU64::MIN).unwrap();
        file.write_all(b"?").unwrap();
        assert_eq!(
            DialGuard::open(&journal.0).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
