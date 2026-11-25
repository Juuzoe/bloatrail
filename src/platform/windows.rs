//! Windows-specific filesystem facts.
//!
//! Bloatrail deliberately avoids a heavyweight Win32 binding: the primitives
//! it needs (free space, link detection, a volume identity, a file identity
//! and on-disk allocation) are three FFI calls plus two checks std already
//! exposes.

use std::fs::Metadata;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use super::DiskUsage;

/// `BY_HANDLE_FILE_INFORMATION` from `fileapi.h`. The three `FILETIME` fields
/// are kept as `u32` pairs because nothing here reads them.
#[repr(C)]
struct ByHandleFileInformation {
    file_attributes: u32,
    creation_time: [u32; 2],
    last_access_time: [u32; 2],
    last_write_time: [u32; 2],
    volume_serial_number: u32,
    file_size_high: u32,
    file_size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetDiskFreeSpaceExW(
        directory_name: *const u16,
        free_bytes_available_to_caller: *mut u64,
        total_number_of_bytes: *mut u64,
        total_number_of_free_bytes: *mut u64,
    ) -> i32;

    fn GetFileInformationByHandle(
        file: std::os::windows::io::RawHandle,
        file_information: *mut ByHandleFileInformation,
    ) -> i32;

    fn GetCompressedFileSizeW(file_name: *const u16, file_size_high: *mut u32) -> u32;
}

/// Bytes a file occupies on disk, as opposed to its apparent length.
///
/// Only files flagged sparse or compressed can occupy less than their length,
/// so every other file returns `meta.len()` without a syscall and `path` is
/// never built. For the flagged ones — Docker and WSL `.vhdx` disks, files on
/// NTFS-compressed folders, dehydrated cloud placeholders — this is what
/// `GetCompressedFileSizeW` reports. Cluster slack is not included. If the
/// query fails, the apparent length is returned, so an error never makes a
/// file look smaller than it is.
#[must_use]
pub(crate) fn allocated_size(meta: &Metadata, path: impl FnOnce() -> PathBuf) -> u64 {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x200;
    const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x800;

    let apparent = meta.len();
    if meta.file_attributes() & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED) == 0 {
        return apparent;
    }

    let mut wide: Vec<u16> = path().as_os_str().encode_wide().collect();
    wide.push(0);
    let mut high: u32 = 0;

    // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the call,
    // and `high` is a live local.
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };

    // INVALID_FILE_SIZE is also a legitimate low word, so only the last error
    // can tell a failure apart from a size whose low 32 bits are all ones.
    if low == u32::MAX && std::io::Error::last_os_error().raw_os_error() != Some(0) {
        return apparent;
    }
    (u64::from(high) << 32) | u64::from(low)
}

/// Capacity and free space of the volume containing `path`.
///
/// Returns `None` when the path cannot be queried (removed drive, permission
/// error, unusual filesystem) — callers treat that as "unknown", never as zero.
#[must_use]
pub fn disk_usage(path: &Path) -> Option<DiskUsage> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);

    let mut available: u64 = 0;
    let mut total: u64 = 0;
    let mut free: u64 = 0;

    // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the call,
    // and the three out-pointers reference live, correctly sized locals.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut free) };

    if ok == 0 || total == 0 {
        return None;
    }
    Some(DiskUsage { total, available })
}

/// Whether an entry redirects somewhere else — a symlink, junction or mount
/// point.
///
/// Junctions are how Windows grafts one volume into another's namespace, so
/// this is the check that makes `--same-filesystem` meaningful here.
///
/// Deliberately *not* `FILE_ATTRIBUTE_REPARSE_POINT`. That attribute is set by
/// a great many things that are not links and must be walked normally:
/// OneDrive and other cloud placeholders, deduplicated files, WIM-backed
/// files, AppX installs. Treating those as links stops the walk at them, and
/// on a stock Windows 11 machine — where OneDrive backs Desktop, Documents and
/// Pictures by default — that silently drops those trees out of every total
/// this tool reports.
///
/// `FileType::is_symlink` is the correct test: on Windows it is true only for
/// *name-surrogate* reparse tags, which is precisely `IO_REPARSE_TAG_SYMLINK`
/// and `IO_REPARSE_TAG_MOUNT_POINT` — the two that point elsewhere.
#[must_use]
pub fn is_reparse_point(meta: &Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// An identifier for the volume a path lives on.
///
/// Windows exposes the true volume serial number only through an open file
/// handle, which would cost one `CreateFile` per directory. Bloatrail instead
/// uses the path prefix (drive letter or UNC share) and refuses to traverse
/// reparse points when `--same-filesystem` is set — together those give the
/// same practical guarantee without the syscall.
#[must_use]
pub fn volume_id(path: &Path, _meta: &Metadata) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    use std::path::{Component, Prefix};

    let prefix = path.components().next().and_then(|c| match c {
        Component::Prefix(p) => Some(p),
        _ => None,
    })?;

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
            letter.to_ascii_uppercase().hash(&mut hasher);
        }
        other => {
            // UNC and device paths: hash the whole prefix.
            format!("{other:?}").hash(&mut hasher);
        }
    }
    Some(hasher.finish())
}

/// The identity facts one handle query reveals about a file.
///
/// Two paths with the same `id` are hardlinks of one NTFS file record: the
/// same bytes on disk under two names. A file ID of all zeros, or the all-ones
/// marker ReFS reports for IDs that do not fit in 64 bits, cannot be trusted
/// to distinguish files, so it degrades the identity to `None` while the link
/// count — which is meaningful regardless — survives. Costs an open handle, so
/// callers should reserve it for files already suspected of colliding.
#[must_use]
pub fn file_identity(path: &Path) -> Option<super::FileIdentity> {
    let file = std::fs::File::open(path).ok()?;
    identity_of(&file)
}

/// The `(volume serial, file index)` of a file with more than one name, for
/// the scanner's count-once check.
///
/// `None` for a file with a single name, and for one whose identity cannot be
/// read or trusted — the scanner then counts it as usual. The handle is opened
/// without data access and with every sharing mode, so files that another
/// process holds open, or that deny reading, are still identified.
#[must_use]
pub(crate) fn hardlink_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::windows::fs::OpenOptionsExt;

    // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;

    let file = std::fs::OpenOptions::new()
        .access_mode(0)
        .share_mode(SHARE_ALL)
        .open(path)
        .ok()?;
    let identity = identity_of(&file)?;
    if identity.links > 1 {
        identity.id
    } else {
        None
    }
}

fn identity_of(file: &std::fs::File) -> Option<super::FileIdentity> {
    // SAFETY: zero is a valid bit pattern for a struct of plain integers.
    let mut info: ByHandleFileInformation = unsafe { std::mem::zeroed() };

    // SAFETY: the handle is open for the duration of the call and `info` is a
    // live, correctly laid out `BY_HANDLE_FILE_INFORMATION`.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return None;
    }

    let index = (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);
    Some(super::FileIdentity {
        id: (index != 0 && index != u64::MAX)
            .then_some((u64::from(info.volume_serial_number), index)),
        links: u64::from(info.number_of_links).max(1),
    })
}
