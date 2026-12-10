//! Keeping the Largest view's lists in step with removals.
//!
//! The scan's tree stays as measured. What has been removed since is recorded
//! beside it, across every removal, and the lists are derived from both.

use std::collections::{HashMap, HashSet};

use bloatrail::cleanup::executor::Removal;
use bloatrail::scanner::tree::{DirTree, FileEntry, NodeId};

/// What has been removed from a scanned tree since the scan.
#[derive(Default)]
pub struct Removed {
    /// Directories that were removed, with everything beneath them.
    gone: HashSet<NodeId>,
    /// Bytes taken from each directory's subtree.
    bytes: HashMap<NodeId, u64>,
}

impl Removed {
    /// Account for `removals`, in the order they happened.
    pub fn record(&mut self, tree: &DirTree, removals: &[Removal]) {
        for removal in removals {
            // The scanned folder itself can be a target, as when a
            // `node_modules` is scanned directly; removing it takes every
            // directory in the tree.
            match tree.find(&removal.path) {
                Some(id) => self.record_directory(tree, id),
                // A file, or a directory the scan did not retain: the nearest
                // directory in the tree above it loses the bytes.
                None => {
                    let parent = removal
                        .path
                        .ancestors()
                        .skip(1)
                        .find_map(|path| tree.find(path));
                    if let Some(id) = parent.filter(|id| !self.gone.contains(id)) {
                        self.subtract(tree, Some(id), removal.bytes);
                    }
                }
            }
        }
    }

    /// The directories still there, ranked by what is left in them.
    pub fn largest_directories(&self, tree: &DirTree, limit: usize) -> Vec<(NodeId, u64)> {
        let mut rows: Vec<(NodeId, u64)> = tree
            .iter()
            .filter(|(id, _)| *id != tree.root() && !self.gone.contains(id))
            .map(|(id, node)| (id, node.total.bytes.saturating_sub(self.taken(id))))
            .collect();
        rows.sort_unstable_by_key(|row| std::cmp::Reverse(row.1));
        rows.truncate(limit);
        rows
    }

    fn taken(&self, id: NodeId) -> u64 {
        self.bytes.get(&id).copied().unwrap_or(0)
    }

    fn record_directory(&mut self, tree: &DirTree, id: NodeId) {
        if self.gone.contains(&id) {
            return;
        }
        // Only what earlier removals left behind still counts above it.
        let left = tree.node(id).total.bytes.saturating_sub(self.taken(id));
        self.subtract(tree, tree.node(id).parent, left);
        let mut stack = vec![id];
        while let Some(id) = stack.pop() {
            self.gone.insert(id);
            stack.extend_from_slice(&tree.node(id).children);
        }
    }

    /// Take `bytes` from `from` and every directory above it.
    fn subtract(&mut self, tree: &DirTree, mut from: Option<NodeId>, bytes: u64) {
        while let Some(id) = from {
            let taken = self.bytes.entry(id).or_default();
            *taken = taken.saturating_add(bytes);
            from = tree.node(id).parent;
        }
    }
}

/// Drop every file that was removed, itself or with a directory around it.
pub fn drop_removed_files(files: &mut Vec<FileEntry>, removals: &[Removal]) {
    files.retain(|file| {
        !removals
            .iter()
            .any(|removal| file.path.starts_with(&removal.path))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use bloatrail::analysis::domain::Category;
    use bloatrail::cleanup::executor::RemovalMethod;
    use bloatrail::scanner::tree::{DirNode, Totals};
    use std::path::PathBuf;

    /// `/r` holding `a` (100, of which `a/target` is 80), `b` (60) and `c` (50).
    fn tree() -> DirTree {
        let node = |name: &str, parent, children: &[NodeId], bytes| DirNode {
            name: name.into(),
            parent,
            children: children.to_vec(),
            depth: 0,
            own: Totals::default(),
            total: Totals {
                bytes,
                ..Totals::default()
            },
            detection: None,
            truncated: false,
        };
        DirTree::new(
            PathBuf::from("/r"),
            vec![
                node("", None, &[1, 3, 4], 210),
                node("a", Some(0), &[2], 100),
                node("target", Some(1), &[], 80),
                node("b", Some(0), &[], 60),
                node("c", Some(0), &[], 50),
            ],
        )
    }

    fn removal(path: &str, bytes: u64) -> Removal {
        Removal {
            path: PathBuf::from(path),
            bytes,
            method: RemovalMethod::Trash,
        }
    }

    fn rows_after(removals: &[Removal]) -> Vec<(NodeId, u64)> {
        let tree = tree();
        let mut removed = Removed::default();
        removed.record(&tree, removals);
        removed.largest_directories(&tree, 10)
    }

    #[test]
    fn a_removed_folder_goes_and_the_folder_around_it_shrinks_and_moves_down() {
        assert_eq!(
            rows_after(&[removal("/r/a/target", 80)]),
            vec![(3, 60), (4, 50), (1, 20)]
        );
    }

    #[test]
    fn folders_inside_a_removed_folder_go_with_it() {
        assert_eq!(rows_after(&[removal("/r/a", 100)]), vec![(3, 60), (4, 50)]);
    }

    #[test]
    fn removing_the_scanned_folder_itself_empties_the_list() {
        assert_eq!(rows_after(&[removal("/r", 210)]), vec![]);

        let mut files = vec![FileEntry {
            path: PathBuf::from("/r/a/target/x.bin"),
            size: 1,
            category: Category::Unknown,
            modified: None,
        }];
        drop_removed_files(&mut files, &[removal("/r", 210)]);
        assert!(files.is_empty());
    }

    #[test]
    fn a_file_removed_from_the_scanned_folder_leaves_its_folders_as_they_were() {
        assert_eq!(
            rows_after(&[removal("/r/old.log", 5)]),
            vec![(1, 100), (2, 80), (3, 60), (4, 50)]
        );
    }

    #[test]
    fn removed_files_shrink_every_folder_above_them() {
        assert_eq!(
            rows_after(&[removal("/r/a/target/deep/old.log", 45)]),
            vec![(3, 60), (1, 55), (4, 50), (2, 35)]
        );
    }

    #[test]
    fn later_removals_do_not_count_the_same_bytes_twice() {
        let tree = tree();
        let mut removed = Removed::default();
        removed.record(&tree, &[removal("/r/a/target/old.log", 30)]);
        removed.record(&tree, &[removal("/r/a/target", 80)]);
        removed.record(&tree, &[removal("/r/a", 100)]);

        assert_eq!(
            removed.largest_directories(&tree, 10),
            vec![(3, 60), (4, 50)]
        );
        assert_eq!(removed.taken(tree.root()), 100);
    }

    #[test]
    fn a_folder_below_the_cut_moves_up_into_the_list() {
        let tree = tree();
        let mut removed = Removed::default();
        assert_eq!(
            removed.largest_directories(&tree, 2),
            vec![(1, 100), (2, 80)]
        );
        removed.record(&tree, &[removal("/r/a", 100)]);
        assert_eq!(
            removed.largest_directories(&tree, 2),
            vec![(3, 60), (4, 50)]
        );
    }

    #[test]
    fn nothing_removed_leaves_the_ranking_as_scanned() {
        assert_eq!(rows_after(&[]), vec![(1, 100), (2, 80), (3, 60), (4, 50)]);
    }

    #[test]
    fn removed_files_leave_the_file_list() {
        let file = |path: &str| FileEntry {
            path: PathBuf::from(path),
            size: 1,
            category: Category::Unknown,
            modified: None,
        };
        let mut files = vec![
            file("/r/a/target/x.bin"),
            file("/r/b/old.log"),
            file("/r/b/kept.log"),
        ];
        drop_removed_files(
            &mut files,
            &[removal("/r/a", 1), removal("/r/b/old.log", 1)],
        );

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, PathBuf::from("/r/b/kept.log"));
    }
}
