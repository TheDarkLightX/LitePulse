//! Execution-directory usage and hard disk limits for the RPC profile.

use std::{
    fmt, fs, io,
    path::{self, Component, Path, PathBuf},
    sync::Mutex,
    time::Duration,
};

// RPC mode's defaults in pulselite/internal/config/config.go:40–43 and
// disk.interval at line 123. GiB is binary and GB is decimal there.
pub const DEFAULT_EXECUTION_LIMIT: u64 = 3 * 1024 * 1024 * 1024;
pub const DEFAULT_TOTAL_LIMIT: u64 = 8 * 1000 * 1000 * 1000;
pub const POLL_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiskLimits {
    pub execution: u64,
    pub total: u64,
}

impl Default for DiskLimits {
    fn default() -> Self {
        Self {
            execution: DEFAULT_EXECUTION_LIMIT,
            total: DEFAULT_TOTAL_LIMIT,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiskUsage {
    pub execution: u64,
    pub watched: u64,
    pub total: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Limit {
    Execution,
    Total,
}

#[derive(Debug)]
pub enum Error {
    Io {
        path: PathBuf,
        source: io::Error,
    },
    Symlink(PathBuf),
    OutsideExecution(PathBuf),
    InvalidLimits,
    Overflow,
    LockUnavailable,
    Exceeded {
        limit: Limit,
        bytes: u64,
        maximum: u64,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(out, "{}: {source}", path.display()),
            Self::Symlink(path) => write!(out, "disk path is a symbolic link: {}", path.display()),
            Self::OutsideExecution(path) => write!(
                out,
                "path is outside the execution directory: {}",
                path.display()
            ),
            Self::InvalidLimits => out.write_str("disk limits must be nonzero"),
            Self::Overflow => out.write_str("disk usage exceeds the byte counter"),
            Self::LockUnavailable => out.write_str("disk guard unavailable"),
            Self::Exceeded {
                limit,
                bytes,
                maximum,
            } => write!(
                out,
                "{limit:?} disk limit exceeded ({bytes} > {maximum} bytes)"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Serializes local writes with accounting. Files in watched directories can
/// still change independently and are remeasured on each check.
pub struct DiskGuard {
    execution: PathBuf,
    watched: Vec<PathBuf>,
    limits: DiskLimits,
    writes: Mutex<()>,
}

impl DiskGuard {
    pub fn new(
        datadir: impl Into<PathBuf>,
        watched: Vec<PathBuf>,
        limits: DiskLimits,
    ) -> Result<Self, Error> {
        if limits.execution == 0 || limits.total == 0 {
            return Err(Error::InvalidLimits);
        }
        let execution = checked_absolute(&datadir.into())?;
        let watched = watched
            .iter()
            .map(|directory| checked_absolute(directory))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            execution,
            watched,
            limits,
            writes: Mutex::new(()),
        })
    }

    pub fn retained_bytes(&self) -> Option<usize> {
        let paths = self.watched.capacity() * size_of::<PathBuf>();
        self.watched.iter().try_fold(
            self.execution.capacity().checked_add(paths)?,
            |sum, path| sum.checked_add(path.capacity()),
        )
    }

    pub fn measure(&self) -> Result<DiskUsage, Error> {
        let _hold = self.writes.lock().map_err(|_| Error::LockUnavailable)?;
        self.scan()
    }

    pub fn check(&self) -> Result<DiskUsage, Error> {
        let usage = self.measure()?;
        self.enforce(usage)?;
        Ok(usage)
    }

    /// Check the high-water mark, including any temporary file still sharing
    /// disk with its destination, before an execution-directory write.
    pub(crate) fn write<T>(
        &self,
        path: &Path,
        additional_bytes: u64,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> Result<T, Error> {
        let _hold = self.writes.lock().map_err(|_| Error::LockUnavailable)?;
        self.owns(path)?;
        let usage = self.scan()?;
        let execution = add(usage.execution, additional_bytes)?;
        let projected = DiskUsage {
            execution,
            watched: usage.watched,
            total: add(execution, usage.watched)?,
        };
        self.enforce(projected)?;
        operation().map_err(|source| disk_io(path, source))
    }

    pub(crate) fn owns(&self, path: &Path) -> Result<(), Error> {
        let target = checked_absolute(path)?;
        if !target.starts_with(&self.execution) || target == self.execution {
            return Err(Error::OutsideExecution(target));
        }
        Ok(())
    }

    fn scan(&self) -> Result<DiskUsage, Error> {
        let execution = usage(&self.execution)?;
        let watched = self
            .watched
            .iter()
            .try_fold(0_u64, |bytes, directory| add(bytes, usage(directory)?))?;
        Ok(DiskUsage {
            execution,
            watched,
            total: add(execution, watched)?,
        })
    }

    fn enforce(&self, usage: DiskUsage) -> Result<(), Error> {
        // The incumbent trips each hard threshold strictly above the limit
        // (pulselite/internal/disk/monitor.go:90–101).
        for (limit, bytes, maximum) in [
            (Limit::Execution, usage.execution, self.limits.execution),
            (Limit::Total, usage.total, self.limits.total),
        ] {
            if bytes > maximum {
                return Err(Error::Exceeded {
                    limit,
                    bytes,
                    maximum,
                });
            }
        }
        Ok(())
    }
}

fn disk_io(path: &Path, source: io::Error) -> Error {
    Error::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn add(a: u64, b: u64) -> Result<u64, Error> {
    a.checked_add(b).ok_or(Error::Overflow)
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>, Error> {
    match fs::symlink_metadata(path) {
        Ok(info) => Ok(Some(info)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(disk_io(path, source)),
    }
}

fn no_symlink_ancestors(path: &Path) -> Result<(), Error> {
    let prefixes: Vec<_> = path
        .ancestors()
        .filter(|prefix| !prefix.as_os_str().is_empty())
        .collect();
    for prefix in prefixes.into_iter().rev() {
        if metadata(prefix)?.is_some_and(|info| info.is_symlink()) {
            return Err(Error::Symlink(prefix.to_path_buf()));
        }
    }
    Ok(())
}

fn checked_absolute(path: &Path) -> Result<PathBuf, Error> {
    let absolute = path::absolute(path).map_err(|source| disk_io(path, source))?;
    no_symlink_ancestors(&absolute)?;
    let mut normal = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                normal.pop();
            }
            component => normal.push(component),
        }
    }
    Ok(normal)
}

fn usage(path: &Path) -> Result<u64, Error> {
    no_symlink_ancestors(path)?;
    let mut total = 0;
    let mut pending = vec![path.to_path_buf()];
    while let Some(entry) = pending.pop() {
        let Some(info) = metadata(&entry)? else {
            continue;
        };
        if info.is_file() {
            // Match the incumbent's regular-file byte accounting, including
            // the logical size of sparse files (disk/monitor.go:17–30).
            total = add(total, info.len())?;
        } else if info.is_dir() {
            let children = match fs::read_dir(&entry) {
                Ok(children) => children,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => return Err(disk_io(&entry, source)),
            };
            for child in children {
                let child = child.map_err(|source| disk_io(&entry, source))?;
                pending.push(child.path());
            }
        }
        // symlink_metadata classifies links separately from their targets.
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            // macOS can spell its temporary directory through the /var symlink.
            let path = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("litepulse-disk-test-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn counts_execution_and_watched_bytes_and_refuses_before_write() {
        let tmp = TempDir::new();
        let execution = tmp.0.join("execution");
        let beacon = tmp.0.join("beacon");
        fs::create_dir(&execution).unwrap();
        fs::create_dir(&beacon).unwrap();
        let path = execution.join("block");
        fs::write(&path, b"ab").unwrap();
        fs::write(beacon.join("state"), b"123").unwrap();
        let guard = DiskGuard::new(
            execution,
            vec![beacon.clone()],
            DiskLimits {
                execution: 5,
                total: 7,
            },
        )
        .unwrap();
        assert_eq!(
            guard.check().unwrap(),
            DiskUsage {
                execution: 2,
                watched: 3,
                total: 5
            }
        );
        let future = path.with_file_name("next");
        guard
            .write(&future, 2, || fs::write(&future, b"cd"))
            .unwrap();
        assert_eq!(guard.check().unwrap().total, 7);
        assert!(matches!(
            guard.write::<()>(&future, 1, || panic!("disk refusal attempted a write")),
            Err(Error::Exceeded {
                limit: Limit::Total,
                ..
            })
        ));
        assert!(matches!(
            guard.write::<()>(&future, 2, || panic!("disk refusal attempted a write")),
            Err(Error::Exceeded {
                limit: Limit::Execution,
                ..
            })
        ));
        assert!(matches!(
            guard.write::<()>(&beacon.join("outside"), 0, || panic!("outside write")),
            Err(Error::OutsideExecution(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn ignores_nested_symlinks_and_refuses_a_symlink_root_or_destination() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new();
        let execution = tmp.0.join("execution");
        let outside = tmp.0.join("outside");
        fs::create_dir(&execution).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("data"), b"hidden").unwrap();
        let link = execution.join("link");
        symlink(&outside, &link).unwrap();
        let disk = DiskGuard::new(execution, Vec::new(), DiskLimits::default()).unwrap();
        assert_eq!(disk.check().unwrap().total, 0);
        assert!(matches!(
            DiskGuard::new(link.clone(), Vec::new(), DiskLimits::default()),
            Err(Error::Symlink(_))
        ));
        assert!(matches!(
            disk.write::<()>(&link.join("data"), 1, || panic!("symlink write")),
            Err(Error::Symlink(_))
        ));
    }
}
