//! Filesystem and I/O operations used by the macOS service controller.

use std::{
    ffi::{CStr, OsStr, OsString},
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use rustix::{
    fs::{self as at, AtFlags, Dir, FileType, Mode, OFlags},
    io::Errno,
};

use super::{ROOT_MARKER, SERVICE_IO_BUFFER};

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
pub(super) const PURGE_DIR: &str = ".purge";

/// Darwin bsd/sys/syslimits.h caps argv plus environment at ARG_MAX (262144).
pub(super) const DARWIN_ARG_MAX: usize = 262_144;
/// Allow that much text twice per stream for a job report and its diagnostics.
pub(super) const INSPECTION_BYTES: usize = 2 * DARWIN_ARG_MAX;

/// The initial subprocess poll is one millisecond, the unit of the timer.
/// Doubling it after idle polls bounds their count logarithmically.
pub(super) const FIRST_POLL: Duration = Duration::from_millis(1);

pub(super) fn remaining(deadline: Instant) -> io::Result<Duration> {
    super::super::deadline_remaining(deadline, Instant::now())
}

/// Opens each component relative to its already-open parent without resolving links.
pub(super) fn open_dir(path: &Path) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(io::Error::other("directory path must be absolute"));
    }
    let mut dir = File::from(at::open("/", DIR, Mode::empty())?);
    let mut walked = PathBuf::from("/");
    for component in path.components().skip(1) {
        let Component::Normal(name) = component else {
            return Err(io::Error::other(
                "directory path must name literal components",
            ));
        };
        walked.push(name);
        dir = at::openat(&dir, name, DIR, Mode::empty())
            .map(File::from)
            .map_err(|error| {
                let error = io::Error::from(error);
                io::Error::new(error.kind(), format!("{}: {error}", walked.display()))
            })?;
    }
    Ok(dir)
}

fn parent(path: &Path) -> io::Result<(File, &OsStr)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing file name"))?;
    Ok((open_dir(path.parent().unwrap())?, name))
}

pub(super) fn owned(info: &fs::Metadata, uid: u32) -> bool {
    info.uid() == uid && info.mode() & 0o022 == 0
}

pub(super) fn directory(path: &Path, uid: u32) -> io::Result<Option<File>> {
    match open_dir(path) {
        Ok(dir) if owned(&dir.metadata()?, uid) => Ok(Some(dir)),
        Ok(_) => Err(io::Error::other(format!(
            "Unsafe directory: {}",
            path.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn ensure_directory(path: &Path, uid: u32) -> io::Result<File> {
    let (parent, name) = parent(path)?;
    match at::mkdirat(&parent, name, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
        Ok(()) => parent.sync_all()?,
        Err(Errno::EXIST) => (),
        Err(error) => return Err(error.into()),
    }
    directory(path, uid)?.ok_or_else(|| io::Error::other("directory disappeared"))
}

fn regular_at(dir: &File, name: &OsStr, uid: u32, flags: OFlags) -> io::Result<Option<File>> {
    let file = match at::openat(dir, name, FILE | flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let info = file.metadata()?;
    if !owned(&info, uid) || !info.is_file() || info.nlink() != 1 {
        return Err(io::Error::other(format!(
            "Unsafe file: {}",
            name.to_string_lossy()
        )));
    }
    Ok(Some(file))
}

pub(super) fn regular(path: &Path, uid: u32, flags: OFlags) -> io::Result<Option<File>> {
    match parent(path) {
        Ok((dir, name)) => regular_at(&dir, name, uid, flags),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn read_text(path: &Path, uid: u32) -> io::Result<Option<String>> {
    regular(path, uid, OFlags::RDONLY)?
        .map(|mut file| {
            let mut text = String::new();
            file.read_to_string(&mut text)?;
            Ok(text)
        })
        .transpose()
}

pub(super) fn sync_file(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    at::fcntl_fullfsync(file)?;
    #[cfg(not(target_os = "macos"))]
    file.sync_all()?;
    Ok(())
}

pub(super) fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    prepare_atomic(path, contents)?.publish()
}

pub(super) struct AtomicWrite {
    dir: File,
    temporary: OsString,
    name: OsString,
}

impl AtomicWrite {
    pub(super) fn publish(self) -> io::Result<()> {
        at::renameat(&self.dir, &self.temporary, &self.dir, &self.name)?;
        self.dir.sync_all()
    }
}

pub(super) fn prepare_atomic(path: &Path, contents: &[u8]) -> io::Result<AtomicWrite> {
    let (dir, name) = parent(path)?;
    let temporary = super::super::temporary(path)?;
    let temporary = temporary.file_name().unwrap();
    unlink(&dir, temporary)?;
    let mut file = File::from(at::openat(
        &dir,
        temporary,
        FILE | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::RUSR | Mode::WUSR,
    )?);
    file.write_all(contents)?;
    sync_file(&file)?;
    Ok(AtomicWrite {
        dir,
        temporary: temporary.to_owned(),
        name: name.to_owned(),
    })
}

pub(super) fn publish(from: &Path, to: &Path) -> io::Result<()> {
    let (source, staged) = parent(from)?;
    let (target, name) = parent(to)?;
    at::renameat(&source, staged, &target, name)?;
    target.sync_all()?;
    source.sync_all()
}

pub(super) fn remove_file(path: &Path) -> io::Result<()> {
    let (dir, name) = match parent(path) {
        Ok(pair) => pair,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    unlink(&dir, name)?;
    dir.sync_all()
}

pub(super) fn unlink(dir: &File, name: &OsStr) -> io::Result<()> {
    match at::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn replace_link(path: &Path, target: &Path) -> io::Result<()> {
    let (dir, name) = parent(path)?;
    let temporary = super::super::temporary(path)?;
    let temporary = temporary.file_name().unwrap();
    unlink(&dir, temporary)?;
    at::symlinkat(target, &dir, temporary)?;
    at::renameat(&dir, temporary, &dir, name)?;
    dir.sync_all()
}

pub(super) fn empty(dir: &File) -> io::Result<bool> {
    for entry in Dir::read_from(dir)? {
        if !dot(entry?.file_name()) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn dot(name: &CStr) -> bool {
    matches!(name.to_bytes(), b"." | b"..")
}

pub(super) fn remove_tree(path: &Path, dir: &File) -> io::Result<()> {
    let (parent, name) = parent(path)?;
    let device = check_removal(&parent, name, dir)?;
    visit_tree(dir, device, false, TreeWalk::Validate)?;
    visit_tree(dir, device, false, TreeWalk::Remove)?;
    remove_empty_dir(path, dir)
}

/// Keep the locked root and marker in place while claiming the contents in a
/// private directory. Retries can finish that directory after an interruption.
/// Exclude concurrent external moves or restores of the root and its contents
/// during purge. A path check and the subsequent unlink are separate syscalls.
pub(super) fn purge_tree(path: &Path, dir: &File, uid: u32) -> io::Result<()> {
    let (parent, name) = parent(path)?;
    let device = check_removal(&parent, name, dir)?;
    visit_tree(dir, device, true, TreeWalk::Validate)?;
    let staged_path = path.join(PURGE_DIR);
    let staged = ensure_directory(&staged_path, uid)?;
    check_removal(dir, OsStr::new(PURGE_DIR), &staged)?;
    if staged.metadata()?.mode() & 0o077 != 0 {
        return Err(io::Error::other("The deletion directory must be private"));
    }
    let marker = at::statat(dir, ROOT_MARKER, AtFlags::SYMLINK_NOFOLLOW)?;
    let staging = at::fstat(&staged)?;
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let child = entry.file_name();
        if dot(child) {
            continue;
        }
        let info = at::statat(dir, child, AtFlags::SYMLINK_NOFOLLOW)?;
        if (info.st_dev, info.st_ino) == (marker.st_dev, marker.st_ino)
            || (info.st_dev, info.st_ino) == (staging.st_dev, staging.st_ino)
        {
            continue;
        }
        match at::statat(&staged, child, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
            Ok(_) => {
                return Err(io::Error::other(
                    "An entry exists in both the root and the deletion directory",
                ));
            }
        }
        check_removal(&parent, name, dir)?;
        check_removal(dir, OsStr::new(PURGE_DIR), &staged)?;
        at::renameat(dir, child, &staged, child)?;
    }
    staged.sync_all()?;
    dir.sync_all()?;
    remove_tree(&staged_path, &staged)?;
    // Keep the marker through the last durable deletion for an interrupted retry.
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        if !dot(entry.file_name()) {
            let info = at::statat(dir, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)?;
            if (info.st_dev, info.st_ino) != (marker.st_dev, marker.st_ino) {
                return Err(io::Error::other(
                    "A directory entry was left during purge; retry",
                ));
            }
        }
    }
    unlink(dir, OsStr::new(ROOT_MARKER))?;
    dir.sync_all()?;
    remove_empty_dir(path, dir)
}

pub(super) fn remove_empty_dir(path: &Path, dir: &File) -> io::Result<()> {
    let (parent, name) = parent(path)?;
    check_removal(&parent, name, dir)?;
    at::unlinkat(&parent, name, AtFlags::REMOVEDIR)?;
    parent.sync_all()
}

fn check_removal(parent: &File, name: &OsStr, dir: &File) -> io::Result<at::Dev> {
    let root = at::fstat(dir)?;
    let named = at::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if (root.st_dev, root.st_ino) != (named.st_dev, named.st_ino) {
        return Err(io::Error::other("directory changed before removal"));
    }
    if at::fstat(parent)?.st_dev != root.st_dev {
        return Err(io::Error::other(
            "Refusing to remove a mounted LitePulse directory",
        ));
    }
    Ok(root.st_dev)
}

/// Use the verified root's device for every component, including the store.
pub(super) fn store_directory(root: &Path, store: &Path, uid: u32) -> io::Result<Option<File>> {
    let mut dir =
        directory(root, uid)?.ok_or_else(|| io::Error::other("Missing LitePulse root"))?;
    let device = at::fstat(&dir)?.st_dev;
    for component in store
        .strip_prefix(root)
        .map_err(io::Error::other)?
        .components()
    {
        let Component::Normal(name) = component else {
            return Err(io::Error::other("Invalid Beacon store path"));
        };
        dir = match at::openat(&dir, name, DIR, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let info = dir.metadata()?;
        if !owned(&info, uid) || at::fstat(&dir)?.st_dev != device {
            return Err(io::Error::other(
                "The Beacon store path crosses a mount or an unowned directory",
            ));
        }
    }
    Ok(Some(dir))
}

pub(super) fn check_recheckpoint(root: &Path, store: &Path, uid: u32) -> io::Result<()> {
    let dir = store_directory(root, store, uid)?
        .ok_or_else(|| io::Error::other("Missing Beacon store"))?;
    visit_tree(&dir, at::fstat(&dir)?.st_dev, false, TreeWalk::Recheckpoint)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TreeWalk {
    Validate,
    Recheckpoint,
    Remove,
}

fn visit_tree(
    dir: &File,
    device: rustix::fs::Dev,
    keep_marker: bool,
    action: TreeWalk,
) -> io::Result<()> {
    // Let the filesystem resolve the marker's name. APFS can match a case
    // variant, and that entry must survive until everything else is removed.
    let marker = match at::statat(dir, ROOT_MARKER, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(marker) if keep_marker => Some((marker.st_dev, marker.st_ino)),
        Ok(_) => {
            return Err(io::Error::other(
                "Found a nested LitePulse installation marker; move that installation out before retrying",
            ));
        }
        Err(Errno::NOENT) => None,
        Err(error) => return Err(error.into()),
    };
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if dot(name) {
            continue;
        }
        let info = at::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if marker == Some((info.st_dev, info.st_ino)) {
            continue;
        }
        if info.st_dev != device {
            return Err(io::Error::other(
                "Refusing to remove across a filesystem mount",
            ));
        }
        match FileType::from_raw_mode(info.st_mode) {
            FileType::Directory => {
                let child = File::from(at::openat(dir, name, DIR, Mode::empty())?);
                let opened = at::fstat(&child)?;
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino) {
                    return Err(io::Error::other("directory changed during removal"));
                }
                visit_tree(&child, device, false, action)?;
                if action == TreeWalk::Remove {
                    let named = at::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
                    if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino) {
                        return Err(io::Error::other("directory moved during removal"));
                    }
                    at::unlinkat(dir, name, AtFlags::REMOVEDIR)?;
                }
            }
            FileType::Symlink if action == TreeWalk::Recheckpoint => {
                return Err(io::Error::other(
                    "Move symbolic links out of the Beacon directory before re-checkpointing",
                ));
            }
            _ if action == TreeWalk::Remove => at::unlinkat(dir, name, AtFlags::empty())?,
            _ => (),
        }
    }
    if action == TreeWalk::Remove {
        dir.sync_all()?;
    }
    Ok(())
}

/// Collects both pipes without blocking on a descendant that inherited them.
/// The deadline is checked before reads, waits, and returning an exit status.
pub(super) fn output_until(command: &mut Command, deadline: Instant) -> io::Result<Output> {
    capture(command, deadline, INSPECTION_BYTES, true)
}

pub(super) fn capture(
    command: &mut Command,
    deadline: Instant,
    max_bytes: usize,
    stdout: bool,
) -> io::Result<Output> {
    remaining(deadline)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(if stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped())
        .spawn()?;
    let result: io::Result<Output> = (|| {
        let mut out = child.stdout.take();
        let mut err = child.stderr.take().unwrap();
        if let Some(out) = &out {
            at::fcntl_setfl(out, at::fcntl_getfl(out)? | OFlags::NONBLOCK)?;
        }
        at::fcntl_setfl(&err, at::fcntl_getfl(&err)? | OFlags::NONBLOCK)?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut drained = (out.is_none(), false);
        let mut pause = FIRST_POLL;
        loop {
            remaining(deadline)?;
            if !drained.0 {
                drained.0 = drain(out.as_mut().unwrap(), &mut stdout, deadline, max_bytes)?;
            }
            if !drained.1 {
                drained.1 = drain(&mut err, &mut stderr, deadline, max_bytes)?;
            }
            if let (true, true, Some(status)) = (drained.0, drained.1, child.try_wait()?) {
                remaining(deadline)?;
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            thread::sleep(pause.min(remaining(deadline)?));
            pause = pause.saturating_mul(2);
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        if !matches!(child.try_wait(), Ok(Some(_))) {
            // Reaping cannot make a timed-out caller wait on the kernel.
            thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
    result.map_err(|error| io::Error::new(error.kind(), format!("{command:?}: {error}")))
}

fn drain(
    pipe: &mut impl Read,
    output: &mut Vec<u8>,
    deadline: Instant,
    max_bytes: usize,
) -> io::Result<bool> {
    let mut buffer = [0; SERVICE_IO_BUFFER];
    loop {
        remaining(deadline)?;
        match pipe.read(&mut buffer) {
            Ok(0) => return Ok(true),
            Ok(n) if n <= max_bytes - output.len() => output.extend_from_slice(&buffer[..n]),
            Ok(_) => {
                return Err(io::Error::other(format!(
                    "subprocess output exceeded {max_bytes} bytes on one stream"
                )));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
}

pub(super) fn run_until(command: &mut Command, deadline: Instant) -> io::Result<()> {
    let output = output_until(command, deadline)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{command:?} failed: {} ({})",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}
