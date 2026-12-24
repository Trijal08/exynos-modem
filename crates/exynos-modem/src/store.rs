//! Where the modem's files live.
//!
//! The CP both reads and writes files through us, and until now the two halves
//! disagreed: reads came from the vendor partitions and writes went to tmpfs, so
//! every boot the modem re-read the factory copy and its own updates evaporated.
//! Both `nv_*.bin` (RFS) and `dds.bin` (the GDDS NV backup, which the CP
//! explicitly restores from) worked that way.
//!
//! So: **the newest copy wins.** A file the CP has written is served back to it;
//! one it has never written comes from the read-only vendor image, which is also
//! what happens on a fresh install, and after Android has run and written a
//! newer one. The initramfs hook that stages the CP's boot files applies the
//! same rule, so what the CP boots from and what we serve is the same image. The
//! vendor partitions are mounted `ro` (both `/mnt/vendor/efs` and
//! `/mnt/vendor/modem_userdata` are f2fs, read-only), so our copy has to live
//! elsewhere regardless.
//!
//! Writing to our own root rather than to the vendor partitions is also a
//! deliberate safety margin, not only a consequence of the `ro` mounts. These
//! files are the modem's calibration and NV state; a bug here that corrupted
//! `/mnt/vendor/efs` would take the factory copy with it and leave nothing to
//! fall back to. **Once this code has proven itself, mounting those partitions
//! `rw` and writing in place is a reasonable next step** -- it would give
//! parity with downstream and let the two stacks share one state. Until then
//! the fallback is genuinely a fallback: the factory image stays pristine and
//! deleting our root restores the original behaviour exactly.
//!
//! Writes land in a `.part` file and are renamed into place only when the CP
//! says the transfer is done. A rename is atomic, so an interrupted write --
//! a crash, a reboot, a truncated transfer -- can never become the file we serve
//! back. That is the discipline downstream's own efs directory shows, where
//! `nv_normal.bin` sits beside a `.tmp` and an `.md5`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The default writable root. `/var/lib` is on the (writable) rootfs; the
/// vendor partitions this mirrors are not writable by us.
pub const DEFAULT_ROOT: &str = "/var/lib/exynos-modem";

/// A class of modem file, which fixes both our subdirectory and the read-only
/// vendor directory we fall back to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// NV images served over RFS.
    Efs,
    /// The GDDS backup (`replay/dds.bin`) the CP writes over oem_ipc1.
    Replay,
    /// Modem log dumps; no vendor original.
    MdsLog,
    /// SIM log dumps; no vendor original.
    SimLog,
    /// UE capability config -- served from firmware, never written here.
    Uecap,
}

impl Kind {
    fn subdir(self) -> &'static str {
        match self {
            Kind::Efs => "efs",
            Kind::Replay => "replay",
            Kind::MdsLog => "mdslog",
            Kind::SimLog => "simlog",
            Kind::Uecap => "uecap",
        }
    }

    /// The read-only vendor directory holding the factory original, if any.
    /// Where the pristine copy lives when we have never written one, most
    /// specific first. The firmware package's directory is on the list because
    /// it is what the driver streams into the CP at a cold boot: seeding a
    /// partial write from it is what keeps the CP's own updates a valid image
    /// rather than a truncated one. The Android mount points are kept for a
    /// rootfs that has them.
    fn vendor(self) -> &'static [&'static str] {
        match self {
            Kind::Efs => &["/mnt/vendor/efs", "/lib/firmware/google/s5400/efs"],
            Kind::Replay => &["/mnt/vendor/modem_userdata/replay"],
            _ => &[],
        }
    }
}

pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new(root: PathBuf) -> Store {
        Store { root }
    }

    /// Our directory for @kind, created on demand.
    fn dir(&self, kind: Kind) -> io::Result<PathBuf> {
        let d = self.root.join(kind.subdir());
        fs::create_dir_all(&d)?;
        Ok(d)
    }

    /// Our copy of @name, whether or not it exists yet.
    pub fn own(&self, kind: Kind, name: &str) -> PathBuf {
        self.root.join(kind.subdir()).join(name)
    }

    /// The file to serve the CP: our copy, unless the vendor one is newer. None
    /// when neither exists.
    pub fn read_path(&self, kind: Kind, name: &str) -> Option<PathBuf> {
        let own = Some(self.own(kind, name)).filter(|p| p.is_file());
        let vendor = kind
            .vendor()
            .iter()
            .map(|root| Path::new(root).join(name))
            .find(|p| p.is_file());
        newest(own, vendor)
    }

    /// True if the path we would serve is the read-only vendor original --
    /// worth saying once in the log, since it means the CP's own updates have
    /// not been seen yet.
    pub fn is_vendor(&self, kind: Kind, name: &str) -> bool {
        self.read_path(kind, name) != Some(self.own(kind, name))
    }

    /// The in-progress file for a write. Renamed over the real one by
    /// [`Store::commit`]; left behind (and ignored by readers) otherwise.
    pub fn part(&self, kind: Kind, name: &str) -> io::Result<PathBuf> {
        Ok(self.dir(kind)?.join(format!("{}.part", name)))
    }

    /// Publish a completed write. Atomic: readers see the old file or the new
    /// one, never a half-written mixture.
    ///
    /// The data goes to the disk first. The CP boots from this file, so after a
    /// power loss it must not have the new name and none of the contents.
    pub fn commit(&self, kind: Kind, name: &str) -> io::Result<PathBuf> {
        let dest = self.dir(kind)?.join(name);
        let part = self.part(kind, name)?;
        fs::File::open(&part)?.sync_all()?;
        fs::rename(part, &dest)?;
        Ok(dest)
    }
}

/// @own, unless @vendor has been written later.
fn newest(own: Option<PathBuf>, vendor: Option<PathBuf>) -> Option<PathBuf> {
    let mtime = |p: &PathBuf| fs::metadata(p).and_then(|m| m.modified()).ok();

    match (own, vendor) {
        (Some(o), Some(v)) if mtime(&v) > mtime(&o) => Some(v),
        (Some(o), _) => Some(o),
        (None, v) => v,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("store{}{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn our_copy_wins_over_the_vendor_original() {
        let root = tmp("own");
        let s = Store::new(root.clone());
        // Nothing written yet: the vendor original is what would be served,
        // and on this host there is none, so nothing at all.
        assert!(s.is_vendor(Kind::Efs, "nv_normal.bin"));

        fs::create_dir_all(root.join("efs")).unwrap();
        fs::write(s.own(Kind::Efs, "nv_normal.bin"), b"ours").unwrap();
        assert!(!s.is_vendor(Kind::Efs, "nv_normal.bin"));
        assert_eq!(
            s.read_path(Kind::Efs, "nv_normal.bin"),
            Some(s.own(Kind::Efs, "nv_normal.bin"))
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_partial_write_is_never_served() {
        let root = tmp("part");
        let s = Store::new(root.clone());
        let part = s.part(Kind::Replay, "dds.bin").unwrap();
        fs::write(&part, b"half").unwrap();
        // A .part on disk must not become the file we hand back.
        assert!(s.read_path(Kind::Replay, "dds.bin").is_none());
        s.commit(Kind::Replay, "dds.bin").unwrap();
        assert_eq!(
            fs::read(s.read_path(Kind::Replay, "dds.bin").unwrap()).unwrap(),
            b"half"
        );
        assert!(!part.exists(), "the .part is consumed by the rename");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_newest_copy_wins() {
        let root = tmp("newest");
        fs::create_dir_all(&root).unwrap();
        let (own, vendor) = (root.join("own"), root.join("vendor"));
        let t = std::time::SystemTime::now();
        let old = t - std::time::Duration::from_secs(60);
        let write = |p: &PathBuf, t| fs::File::create(p).unwrap().set_modified(t).unwrap();

        write(&own, t);
        write(&vendor, old);
        assert_eq!(newest(Some(own.clone()), Some(vendor.clone())), Some(own.clone()));
        write(&vendor, t);
        write(&own, old);
        assert_eq!(newest(Some(own.clone()), Some(vendor.clone())), Some(vendor.clone()));
        assert_eq!(newest(None, Some(vendor.clone())), Some(vendor));
        assert_eq!(newest(Some(own.clone()), None), Some(own));
        fs::remove_dir_all(&root).ok();
    }
}
