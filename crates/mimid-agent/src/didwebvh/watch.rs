//! The inotify side of the `[did_webvh]` file watch (bead mimid-67e0.1):
//! it wakes the sync loop when the kernel says a watched file was written
//! and closed (`IN_CLOSE_WRITE`) or renamed into place (`IN_MOVED_TO`),
//! and [`super::LogWatch::check`], run before that sync, compares the
//! files as it does at every turn.
//!
//! The directory holding each file is watched, not the file: a rename
//! into place puts a new inode at the path, and a watch on the file
//! would stay on the inode it replaced. A directory that is missing is
//! waited for at its nearest existing ancestor (`IN_CREATE`,
//! `IN_MOVED_TO` of the next component), one level at a time, so
//! removing and recreating it is seen without a timer.
//!
//! A watch that is lost (`IN_IGNORED`, `IN_DELETE_SELF`, `IN_MOVE_SELF`,
//! `IN_UNMOUNT`) or a queue that overflowed (`IN_Q_OVERFLOW`, after which
//! events were dropped) makes every watch be added again by path and the
//! files be compared at once. A directory that could not be watched for
//! any other reason (permission, the per-user watch limit) is logged
//! once (`agent_did_webvh_watch_failed`) and tried again at each sync
//! turn, which looks at the files anyway; a read of the inotify
//! descriptor that fails ends the watch, logged, and leaves the turns.

use std::collections::HashMap;
use std::ffi::OsString;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;
use tokio::io::unix::AsyncFd;
use tokio::sync::{Notify, watch};

/// What every watch asks for. One mask for all, because one directory
/// can be both a file's and the ancestor of another file's missing
/// directory, and the kernel keeps one mask per inode and instance.
const MASK: WatchFlags = WatchFlags::CLOSE_WRITE
    .union(WatchFlags::MOVED_TO)
    .union(WatchFlags::CREATE)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF)
    .union(WatchFlags::ONLYDIR);

/// The read buffer: room for many events, and at least one with the
/// longest name (16 octets of header and `NAME_MAX` + 1 of name).
const READ_BUFFER: usize = 8192;

/// One directory that holds watched files.
struct Target {
    dir: PathBuf,
    names: Vec<OsString>,
}

/// Why a watch descriptor is held.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Role {
    /// It is `targets[i].dir`: an event naming one of its files wakes.
    Dir(usize),
    /// It is the nearest existing ancestor of `targets[i].dir`, which is
    /// missing; `next` is the component below it towards that directory.
    Ancestor(usize, OsString),
}

/// One event as read, owned so the reader's buffer can be reused.
#[derive(Debug)]
pub(super) struct Seen {
    wd: i32,
    flags: ReadFlags,
    name: Option<OsString>,
}

/// A test's step run between a failed watch and its parent's.
#[cfg(test)]
type Between = Box<dyn FnMut(&Path) + Send>;

/// The inotify instance and what each of its watches is for.
pub(crate) struct Watches {
    fd: OwnedFd,
    targets: Vec<Target>,
    wds: HashMap<i32, Vec<Role>>,
    /// Some directory is neither watched nor waited for at an ancestor.
    degraded: bool,
    /// Called with a missing directory after its watch failed and
    /// before its parent's is added, so a test can make it in between.
    #[cfg(test)]
    between: Option<Between>,
}

/// Whether `error` from `inotify_add_watch` means the path is not there
/// (or not a directory) yet.
fn missing(error: Errno) -> bool {
    error == Errno::NOENT || error == Errno::NOTDIR
}

/// `path`'s parent as a path the kernel resolves: `.` for a bare name.
fn parent_of(path: &Path) -> Option<&Path> {
    path.parent().map(|parent| {
        if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        }
    })
}

impl Watches {
    /// An instance watching the directories of `files`.
    ///
    /// # Errors
    ///
    /// The instance could not be made (the per-user instance limit, the
    /// file table); the caller falls back to the sync turns.
    pub(crate) fn new(files: &[&Path]) -> std::io::Result<Self> {
        let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        let mut targets: Vec<Target> = Vec::new();
        for file in files {
            let (Some(dir), Some(name)) = (parent_of(file), file.file_name()) else {
                continue;
            };
            match targets.iter_mut().find(|target| target.dir == dir) {
                Some(target) => target.names.push(name.to_owned()),
                None => targets.push(Target {
                    dir: dir.to_owned(),
                    names: vec![name.to_owned()],
                }),
            }
        }
        let mut watches = Self {
            fd,
            targets,
            wds: HashMap::new(),
            degraded: false,
            #[cfg(test)]
            between: None,
        };
        watches.rewatch();
        Ok(watches)
    }

    fn add(&self, path: &Path) -> Result<i32, Errno> {
        inotify::add_watch(&self.fd, path, MASK)
    }

    /// Where target `index` is watched, and why: its directory, or, while
    /// that is missing, its nearest existing ancestor, for the next
    /// component down. Every watch added on the way is pushed to `added`.
    ///
    /// A directory made after its watch failed and before its parent's
    /// was added is not reported: its `IN_CREATE` came before there was a
    /// watch to queue it on (bead mimid-awnp). So once the parent is
    /// watched, the child is looked for, and if it is there now the
    /// search starts again from the target's directory. A child made
    /// after that look is reported by the parent's watch.
    fn place(
        &mut self,
        index: usize,
        added: &mut Vec<i32>,
    ) -> Result<(i32, Role), (PathBuf, Errno)> {
        let dir = self.targets[index].dir.clone();
        'down: loop {
            let error = match self.add(&dir) {
                Ok(wd) => {
                    added.push(wd);
                    return Ok((wd, Role::Dir(index)));
                }
                Err(error) => error,
            };
            if !missing(error) {
                return Err((dir, error));
            }
            let mut child = dir.as_path();
            loop {
                let (Some(parent), Some(next)) = (parent_of(child), child.file_name()) else {
                    return Err((child.to_owned(), Errno::NOENT));
                };
                #[cfg(test)]
                if let Some(between) = self.between.as_mut() {
                    between(child);
                }
                match self.add(parent) {
                    Ok(wd) => {
                        added.push(wd);
                        if child.is_dir() {
                            continue 'down;
                        }
                        return Ok((wd, Role::Ancestor(index, next.to_owned())));
                    }
                    Err(error) if missing(error) => child = parent,
                    Err(error) => return Err((parent.to_owned(), error)),
                }
            }
        }
    }

    /// Adds every watch again by path, waiting at an ancestor for a
    /// directory that is missing, and removes the watches no longer
    /// wanted (one left on a directory that moved away, an ancestor
    /// whose child has come).
    fn rewatch(&mut self) {
        let mut wds: HashMap<i32, Vec<Role>> = HashMap::new();
        let mut added: Vec<i32> = Vec::new();
        let mut failed: Option<(PathBuf, Errno)> = None;
        for index in 0..self.targets.len() {
            match self.place(index, &mut added) {
                Ok((wd, role)) => wds.entry(wd).or_default().push(role),
                Err(failure) => failed = Some(failure),
            }
        }
        // A watch added on the way and not kept is removed as well.
        for old in self
            .wds
            .keys()
            .chain(&added)
            .filter(|wd| !wds.contains_key(wd))
        {
            // The kernel may already have dropped it (a deleted
            // directory): nothing to do then.
            let _ = inotify::remove_watch(&self.fd, *old);
        }
        self.wds = wds;
        match failed {
            Some((path, error)) if !self.degraded => {
                tracing::warn!(
                    name: "agent_did_webvh_watch_failed",
                    path = %path.display(),
                    error = &std::io::Error::from(error) as &dyn std::error::Error,
                    "a did:webvh log directory cannot be watched; it is looked at each sync turn"
                );
                self.degraded = true;
            }
            Some(_) => {}
            None => self.degraded = false,
        }
    }

    /// Takes `seen`: `true` when the files are to be compared now.
    pub(super) fn handle(&mut self, seen: &Seen) -> bool {
        if seen.flags.contains(ReadFlags::QUEUE_OVERFLOW) {
            self.rewatch();
            return true;
        }
        let Some(roles) = self.wds.get(&seen.wd) else {
            // A watch removed here, whose IN_IGNORED came after.
            return false;
        };
        if seen.flags.intersects(
            ReadFlags::IGNORED | ReadFlags::DELETE_SELF | ReadFlags::MOVE_SELF | ReadFlags::UNMOUNT,
        ) {
            if seen.flags.contains(ReadFlags::IGNORED) {
                self.wds.remove(&seen.wd);
            }
            self.rewatch();
            return true;
        }
        let Some(name) = &seen.name else {
            return false;
        };
        let mut look = false;
        let mut again = false;
        for role in roles {
            match role {
                Role::Dir(index) => {
                    look |= seen
                        .flags
                        .intersects(ReadFlags::CLOSE_WRITE | ReadFlags::MOVED_TO)
                        && self.targets[*index].names.contains(name);
                }
                Role::Ancestor(_, next) => {
                    again |= seen
                        .flags
                        .intersects(ReadFlags::CREATE | ReadFlags::MOVED_TO)
                        && next == name;
                }
            }
        }
        if again {
            self.rewatch();
        }
        look || again
    }

    /// Every event `fd` has ready, until it would block.
    fn read(fd: impl AsFd) -> Result<Vec<Seen>, Errno> {
        let mut buffer = [MaybeUninit::<u8>::uninit(); READ_BUFFER];
        let mut reader = inotify::Reader::new(fd, &mut buffer);
        let mut seen = Vec::new();
        loop {
            match reader.next() {
                Ok(event) => seen.push(Seen {
                    wd: event.wd(),
                    flags: event.events(),
                    name: event
                        .file_name()
                        .map(|name| std::ffi::OsStr::from_bytes(name.to_bytes()).to_owned()),
                }),
                Err(Errno::AGAIN) => return Ok(seen),
                Err(Errno::INTR) => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Follows the events until `stop` turns `true`: wakes `wake` (the
    /// store's `sync_wanted`) when the files are to be compared, and on
    /// `retry` (each sync turn) adds the watches again while one is
    /// missing.
    pub(crate) async fn run(
        mut self,
        wake: Arc<Notify>,
        retry: Arc<Notify>,
        mut stop: watch::Receiver<bool>,
    ) {
        // WORKAROUND: tokio 1.53 deprecates its safe AsyncFd constructors
        // (tokio-rs/tokio#8587) because an arbitrary `T` may change the
        // descriptor `as_raw_fd` returns, and its replacement,
        // `register_with_interest`, is `unsafe`, which this crate forbids.
        // An `OwnedFd` returns the one descriptor it owns until dropped,
        // which is the condition that function asks its caller to uphold.
        // Remove the `allow` when tokio offers a safe constructor for an
        // `OwnedFd`.
        #[allow(deprecated)]
        let registered = self
            .fd
            .try_clone()
            .and_then(|fd| AsyncFd::with_interest(fd, tokio::io::Interest::READABLE));
        let readable = match registered {
            Ok(readable) => readable,
            Err(error) => {
                tracing::warn!(
                    name: "agent_did_webvh_watch_failed",
                    error = &error as &dyn std::error::Error,
                    "the did:webvh log watch cannot run; the files are looked at each sync turn"
                );
                return;
            }
        };
        loop {
            let mut guard = tokio::select! {
                _ = stop.wait_for(|stopped| *stopped) => return,
                () = retry.notified(), if self.degraded => {
                    self.rewatch();
                    wake.notify_one();
                    continue;
                }
                ready = readable.readable() => match ready {
                    Ok(guard) => guard,
                    Err(error) => {
                        tracing::warn!(
                            name: "agent_did_webvh_watch_failed",
                            error = &error as &dyn std::error::Error,
                            "the did:webvh log watch stopped; the files are looked at each sync turn"
                        );
                        return;
                    }
                },
            };
            let events = match Self::read(readable.get_ref()) {
                Ok(events) => events,
                Err(error) => {
                    tracing::warn!(
                        name: "agent_did_webvh_watch_failed",
                        error = &std::io::Error::from(error) as &dyn std::error::Error,
                        "the did:webvh log watch stopped; the files are looked at each sync turn"
                    );
                    return;
                }
            };
            guard.clear_ready();
            let mut look = false;
            for seen in &events {
                look |= self.handle(seen);
            }
            if look {
                wake.notify_one();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A watch of `files` running until the returned sender says stop;
    /// its wake-up, and a second descriptor of its instance.
    fn start(files: &[&Path]) -> (Arc<Notify>, OwnedFd, watch::Sender<bool>) {
        let watches = Watches::new(files).unwrap();
        let fd = watches.fd.try_clone().unwrap();
        let wake = Arc::new(Notify::new());
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(watches.run(Arc::clone(&wake), Arc::new(Notify::new()), stopped));
        (wake, fd, stop)
    }

    #[tokio::test]
    async fn a_write_and_close_wakes() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("did.jsonl");
        let (wake, _fd, _stop) = start(&[&log]);
        std::fs::write(&log, b"x").unwrap();
        wake.notified().await;
    }

    #[tokio::test]
    async fn a_rename_into_place_wakes_and_the_witness_file_is_watched() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("did.jsonl");
        let witness = dir.path().join("witness").join("did-witness.json");
        std::fs::create_dir(dir.path().join("witness")).unwrap();
        let (wake, _fd, _stop) = start(&[&log, &witness]);
        let temporary = dir.path().join("did.jsonl.tmp");
        std::fs::write(&temporary, b"x").unwrap();
        std::fs::rename(&temporary, &log).unwrap();
        wake.notified().await;
        std::fs::write(&witness, b"{}").unwrap();
        wake.notified().await;
    }

    /// Another file in the directory wakes nothing: written first, it
    /// would have stored a wake-up the handler's answer shows.
    #[test]
    fn another_file_in_the_directory_is_not_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("did.jsonl");
        let mut watches = Watches::new(&[&log]).unwrap();
        std::fs::write(dir.path().join("other"), b"x").unwrap();
        std::fs::write(&log, b"x").unwrap();
        let seen = Watches::read(&watches.fd).unwrap();
        let looks: Vec<bool> = seen.iter().map(|seen| watches.handle(seen)).collect();
        let names: Vec<_> = seen.iter().map(|seen| seen.name.clone()).collect();
        // Each file: IN_CREATE, then IN_CLOSE_WRITE.
        assert_eq!(
            names,
            [
                Some("other"),
                Some("other"),
                Some("did.jsonl"),
                Some("did.jsonl")
            ]
            .map(|name| name.map(OsString::from))
        );
        assert_eq!(looks, [false, false, false, true]);
    }

    /// Reads what the kernel queued and hands it to `watches`: whether
    /// any of it was a reason to look. The kernel queues an event within
    /// the call that caused it, so this sees every one so far.
    fn take(watches: &mut Watches) -> bool {
        let seen = Watches::read(&watches.fd).unwrap();
        seen.iter()
            .fold(false, |look, seen| watches.handle(seen) | look)
    }

    fn roles(watches: &Watches) -> Vec<Role> {
        watches.wds.values().flatten().cloned().collect()
    }

    #[test]
    fn a_removed_and_recreated_directory_is_watched_again() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("a").join("b");
        std::fs::create_dir_all(&sub).unwrap();
        let log = sub.join("did.jsonl");
        let mut watches = Watches::new(&[&log]).unwrap();
        assert_eq!(roles(&watches), [Role::Dir(0)]);
        std::fs::remove_dir_all(dir.path().join("a")).unwrap();
        // The loss of the watch is a reason to look; the wait moves to
        // the nearest directory that is there.
        assert!(take(&mut watches));
        assert_eq!(roles(&watches), [Role::Ancestor(0, "a".into())]);
        std::fs::create_dir(dir.path().join("a")).unwrap();
        assert!(take(&mut watches));
        assert_eq!(roles(&watches), [Role::Ancestor(0, "b".into())]);
        std::fs::create_dir(&sub).unwrap();
        assert!(take(&mut watches));
        assert_eq!(roles(&watches), [Role::Dir(0)]);
        assert!(!watches.degraded);
        std::fs::write(&log, b"x").unwrap();
        assert!(take(&mut watches));
        // Only the directory's watch is left: the ancestors' were
        // removed, and their IN_IGNORED is no reason to look.
        assert_eq!(watches.wds.len(), 1);
        assert!(!take(&mut watches));
    }

    /// Bead mimid-awnp: a directory made after its watch failed and
    /// before its parent's was added sent its IN_CREATE to no watch, so
    /// the watch waited at the parent for a directory already there, and
    /// a log written into it woke nothing. The hook makes the directory
    /// in that window every time.
    #[test]
    fn a_directory_made_while_its_parent_is_being_watched_is_watched() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("a");
        std::fs::create_dir(&sub).unwrap();
        let log = sub.join("did.jsonl");
        let mut watches = Watches::new(&[&log]).unwrap();
        std::fs::remove_dir(&sub).unwrap();
        let made = sub.clone();
        watches.between = Some(Box::new(move |missing: &Path| {
            if missing == made && !made.exists() {
                std::fs::create_dir(&made).unwrap();
            }
        }));
        // The loss of the watch: it is placed again, the directory made
        // between the two adds.
        assert!(take(&mut watches));
        assert_eq!(roles(&watches), [Role::Dir(0)]);
        std::fs::write(&log, b"x").unwrap();
        assert!(take(&mut watches));
    }

    /// A directory moved away and another put in its place: the watch
    /// follows the path, not the moved inode.
    #[test]
    fn a_directory_moved_away_and_replaced_is_watched_by_path() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("a");
        std::fs::create_dir(&sub).unwrap();
        let log = sub.join("did.jsonl");
        let mut watches = Watches::new(&[&log]).unwrap();
        std::fs::rename(&sub, dir.path().join("old")).unwrap();
        assert!(take(&mut watches));
        std::fs::create_dir(&sub).unwrap();
        assert!(take(&mut watches));
        // A write in the moved directory is not the log.
        std::fs::write(dir.path().join("old").join("did.jsonl"), b"x").unwrap();
        assert!(!take(&mut watches));
        std::fs::write(&log, b"x").unwrap();
        assert!(take(&mut watches));
    }

    /// A watch removed behind the instance's back (as the kernel does
    /// for an unmount) comes back from its IN_IGNORED.
    #[tokio::test]
    async fn a_lost_watch_is_added_again() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("did.jsonl");
        let watches = Watches::new(&[&log]).unwrap();
        let [wd] = <[i32; 1]>::try_from(watches.wds.keys().copied().collect::<Vec<_>>()).unwrap();
        let fd = watches.fd.try_clone().unwrap();
        let wake = Arc::new(Notify::new());
        let (_stop, stopped) = watch::channel(false);
        tokio::spawn(watches.run(Arc::clone(&wake), Arc::new(Notify::new()), stopped));
        inotify::remove_watch(&fd, wd).unwrap();
        wake.notified().await;
        std::fs::write(&log, b"x").unwrap();
        wake.notified().await;
    }

    /// IN_Q_OVERFLOW means events were dropped, a lost watch's among
    /// them perhaps: every watch is added again and the files compared.
    /// The overflow is handed in, since the kernel's queue limit is
    /// root's to lower; the lost watch is real.
    #[test]
    fn an_overflow_adds_the_watches_again_and_looks() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("did.jsonl");
        let mut watches = Watches::new(&[&log]).unwrap();
        let [wd] = <[i32; 1]>::try_from(watches.wds.keys().copied().collect::<Vec<_>>()).unwrap();
        inotify::remove_watch(&watches.fd, wd).unwrap();
        // Its IN_IGNORED was dropped with the rest.
        let dropped = Watches::read(&watches.fd).unwrap();
        assert!(
            dropped
                .iter()
                .all(|seen| seen.flags.contains(ReadFlags::IGNORED))
        );
        let overflow = Seen {
            wd: -1,
            flags: ReadFlags::QUEUE_OVERFLOW,
            name: None,
        };
        assert!(watches.handle(&overflow));
        std::fs::write(&log, b"x").unwrap();
        let seen = Watches::read(&watches.fd).unwrap();
        assert!(seen.iter().any(|seen| watches.handle(seen)), "{seen:?}");
    }

    /// A directory that cannot be watched is retried at each sync turn,
    /// and is watched once it can be.
    #[tokio::test]
    async fn an_unwatchable_directory_is_retried_each_turn() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        let log = locked.join("inner").join("did.jsonl");
        std::fs::create_dir(locked.join("inner")).unwrap();
        // No search permission on `locked`: `inner` cannot be resolved.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let watches = Watches::new(&[&log]).unwrap();
        if !watches.degraded {
            // Root resolves it anyway; nothing to test.
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let wake = Arc::new(Notify::new());
        let retry = Arc::new(Notify::new());
        let (_stop, stopped) = watch::channel(false);
        tokio::spawn(watches.run(Arc::clone(&wake), Arc::clone(&retry), stopped));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        retry.notify_one();
        wake.notified().await;
        std::fs::write(&log, b"x").unwrap();
        wake.notified().await;
    }
}
