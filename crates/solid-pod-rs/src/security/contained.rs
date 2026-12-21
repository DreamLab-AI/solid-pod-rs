//! Containment check for an operation on a path below a storage root.
//!
//! Deleting a directory tree with `remove_dir_all` does not follow a symbolic
//! link at the path itself, but it does resolve every *earlier* component
//! through whatever links it meets: if `<root>/pods` is a link to `/srv/x`,
//! removing `<root>/pods/<key>` removes `/srv/x/<key>`. [`check_within`] walks
//! the path from the root down and refuses before anything is touched.

use std::io;
use std::path::{Component, Path, PathBuf};

/// Check that `path` lies lexically below `root` and that no component from
/// `root` (exclusive) down to `path` (inclusive) is a symbolic link, and that
/// every component above `path` that exists is a directory.
///
/// `root` itself is taken as given (an operator may point the server at a
/// link). A component that does not exist ends the walk successfully:
/// nothing below it exists to be read, written or removed. Call this
/// immediately before the operation; it narrows, but cannot close, the window
/// in which another process with write access to the tree swaps a directory
/// for a link.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] when `path` is not below `root` or has a
/// `..`, `.` or root component after it; [`io::ErrorKind::Other`] naming the
/// offending component when it is a symbolic link or not a directory; any
/// other error `symlink_metadata` reports.
///
/// # Example
///
/// ```
/// use solid_pod_rs::security::contained::check_within;
///
/// let root = tempfile::tempdir().unwrap();
/// std::fs::create_dir_all(root.path().join("pods/a")).unwrap();
/// assert!(check_within(root.path(), &root.path().join("pods/a")).is_ok());
/// assert!(check_within(root.path(), &root.path().join("pods/../etc")).is_err());
/// assert!(check_within(root.path(), std::path::Path::new("/etc")).is_err());
/// ```
pub fn check_within(root: &Path, path: &Path) -> io::Result<()> {
    let rel = path.strip_prefix(root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} is outside the storage root {}",
                path.display(),
                root.display()
            ),
        )
    })?;
    let parts: Vec<Component<'_>> = rel.components().collect();
    let mut current = PathBuf::from(root);
    for (i, part) in parts.iter().enumerate() {
        let Component::Normal(name) = part else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} leaves the storage root {}",
                    path.display(),
                    root.display()
                ),
            ));
        };
        current.push(name);
        let meta = match std::fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if meta.file_type().is_symlink() {
            return Err(io::Error::other(format!(
                "{} is a symbolic link: refusing to operate on {} through it",
                current.display(),
                path.display()
            )));
        }
        let last = i + 1 == parts.len();
        if !last && !meta.is_dir() {
            return Err(io::Error::other(format!(
                "{} is not a directory",
                current.display()
            )));
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_plain_tree_is_within() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("a/b/c")).unwrap();
        std::fs::write(t.path().join("a/b/f"), "x").unwrap();
        check_within(t.path(), &t.path().join("a/b/c")).unwrap();
        check_within(t.path(), &t.path().join("a/b/f")).unwrap();
        check_within(t.path(), &t.path().join("a/missing/deeper")).unwrap();
    }

    #[test]
    fn a_link_at_any_depth_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(elsewhere.path().join("x/y")).unwrap();
        std::fs::create_dir_all(t.path().join("a")).unwrap();
        symlink(elsewhere.path(), t.path().join("a/link")).unwrap();
        for p in ["a/link", "a/link/x", "a/link/x/y"] {
            let err = check_within(t.path(), &t.path().join(p)).unwrap_err();
            assert!(err.to_string().contains("symbolic link"), "{p}: {err}");
        }
        // A link at the top level, directly below the root.
        symlink(elsewhere.path(), t.path().join("top")).unwrap();
        assert!(check_within(t.path(), &t.path().join("top/x")).is_err());
    }

    #[test]
    fn a_file_in_the_middle_is_refused() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("f"), "x").unwrap();
        let err = check_within(t.path(), &t.path().join("f/g")).unwrap_err();
        assert!(err.to_string().contains("not a directory"), "{err}");
    }

    #[test]
    fn leaving_the_root_is_refused() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("a")).unwrap();
        for p in [t.path().join("a/../a"), t.path().join("a/./b")] {
            // `Path::components` drops interior `.`, so only `..` refuses here.
            let r = check_within(t.path(), &p);
            if p.to_string_lossy().contains("..") {
                assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            } else {
                r.unwrap();
            }
        }
        let other = tempfile::tempdir().unwrap();
        assert_eq!(
            check_within(t.path(), other.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_linked_root_is_taken_as_given() {
        let real = tempfile::tempdir().unwrap();
        let holder = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(real.path().join("pods/a")).unwrap();
        let root = holder.path().join("root-link");
        symlink(real.path(), &root).unwrap();
        check_within(&root, &root.join("pods/a")).unwrap();
    }
}
