use aegisx_ebpf_helper::file_scope::{DirectoryScopeError, PinnedDirectory};
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let path = base.join(format!("aegisx-directory-test-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

// Removing O_DIRECTORY or accidentally using a write-capable open must fail
// these real-fixture checks; expected inode comes independently from std stat.
#[test]
fn selects_a_real_directory_without_modifying_its_contents() {
    let scratch = Scratch::new();
    let file = scratch.0.join("keep");
    fs::write(&file, b"unchanged").unwrap();
    let expected = fs::metadata(&scratch.0).unwrap();
    let selected = PinnedDirectory::open(&scratch.0).unwrap();
    let metadata = selected.metadata().unwrap();
    assert_eq!(metadata.inode, expected.ino());
    assert_eq!(metadata.dev_major, libc::major(expected.dev()));
    assert_eq!(metadata.dev_minor, libc::minor(expected.dev()));
    assert_ne!(metadata.mount_id, 0);
    selected.verify_location().unwrap();
    assert_eq!(fs::read(file).unwrap(), b"unchanged");
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
}

#[test]
fn rejects_root_and_ambiguous_or_overlong_unix_paths() {
    for path in [
        "", ".", "relative", "/tmp/..", "/tmp/./a", "/tmp//a", "/tmp/", "//tmp",
    ] {
        assert!(
            matches!(
                PinnedDirectory::open(Path::new(path)),
                Err(DirectoryScopeError::InvalidPath)
            ),
            "accepted {path:?}"
        );
    }
    assert!(matches!(
        PinnedDirectory::open(Path::new("/")),
        Err(DirectoryScopeError::RootForbidden)
    ));
    let overlong = [b"/".as_slice(), &[b'a'; 4095]].concat();
    for bytes in [b"/tmp/a\0b".to_vec(), overlong] {
        assert!(matches!(
            PinnedDirectory::open(Path::new(&OsString::from_vec(bytes))),
            Err(DirectoryScopeError::InvalidPath)
        ));
    }
    let maximum = OsString::from_vec([b"/".as_slice(), &[b'a'; 4094]].concat());
    assert!(matches!(
        PinnedDirectory::open(Path::new(&maximum)),
        Err(DirectoryScopeError::Io(_))
    )); // lexically allowed length; the OS rejects the oversized component.
}

#[test]
fn refuses_final_and_ancestor_symlinks_instead_of_canonicalizing() {
    let scratch = Scratch::new();
    let real = scratch.0.join("real");
    fs::create_dir(&real).unwrap();
    fs::create_dir(real.join("child")).unwrap();
    let alias = scratch.0.join("alias");
    symlink(&real, &alias).unwrap();
    for path in [alias.clone(), alias.join("child")] {
        assert!(matches!(
            PinnedDirectory::open(&path),
            Err(DirectoryScopeError::Io(_))
        ));
    }
}

#[test]
fn missing_and_regular_file_targets_are_not_selected_or_created() {
    let scratch = Scratch::new();
    let missing = scratch.0.join("missing");
    assert!(PinnedDirectory::open(&missing).is_err());
    assert!(!missing.exists());
    let regular = scratch.0.join("regular");
    fs::write(&regular, b"keep").unwrap();
    assert!(PinnedDirectory::open(&regular).is_err());
    assert_eq!(fs::read(regular).unwrap(), b"keep");
}

#[test]
fn supports_non_utf8_directory_names_without_lossy_conversion() {
    let scratch = Scratch::new();
    let path = scratch.0.join(OsString::from_vec(b"dir-\xff".to_vec()));
    fs::create_dir(&path).unwrap();
    let selected = PinnedDirectory::open(&path).unwrap();
    selected.verify_location().unwrap();
    assert_eq!(
        selected.metadata().unwrap().inode,
        fs::metadata(path).unwrap().ino()
    );
}

#[test]
fn rename_and_replacement_do_not_rebind_the_held_directory() {
    let scratch = Scratch::new();
    let original = scratch.0.join("selected");
    let moved = scratch.0.join("moved");
    fs::create_dir(&original).unwrap();
    let selected = PinnedDirectory::open(&original).unwrap();
    let before = selected.metadata().unwrap();
    fs::rename(&original, &moved).unwrap();
    fs::create_dir(&original).unwrap();
    assert_ne!(fs::metadata(&original).unwrap().ino(), before.inode);
    assert!(matches!(
        selected.verify_location(),
        Err(DirectoryScopeError::LocationChanged)
    ));
    assert_eq!(selected.metadata().unwrap(), before);
    assert_eq!(fs::metadata(moved).unwrap().ino(), before.inode);
}

#[test]
fn removed_selected_directory_fails_verification_without_rebinding() {
    let scratch = Scratch::new();
    let path = scratch.0.join("selected");
    fs::create_dir(&path).unwrap();
    let selected = PinnedDirectory::open(&path).unwrap();
    let before = selected.metadata().unwrap();
    fs::remove_dir(&path).unwrap();
    assert!(selected.verify_location().is_err());
    assert_eq!(selected.metadata().unwrap(), before);
}

#[test]
fn substitution_with_a_symlink_fails_location_verification() {
    let scratch = Scratch::new();
    let original = scratch.0.join("selected");
    let moved = scratch.0.join("moved");
    fs::create_dir(&original).unwrap();
    let selected = PinnedDirectory::open(&original).unwrap();
    fs::rename(&original, &moved).unwrap();
    symlink(&moved, &original).unwrap();
    assert!(selected.verify_location().is_err());
    assert_eq!(
        selected.metadata().unwrap().inode,
        fs::metadata(moved).unwrap().ino()
    );
}
