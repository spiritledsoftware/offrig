//! Shared RAII advisory `flock` guard (`unsafe_code = "forbid"`).

use std::fs::File;

use rustix::fs::{FlockOperation, flock};

/// RAII guard for an advisory `flock` lockfile that explicitly issues `LOCK_UN` on drop so
/// parallel `fork()`/`exec()` child processes holding a transiently duplicated open file
/// description cannot keep the lock pinned past guard drop.
#[derive(Debug)]
pub(crate) struct FlockGuard(File);

impl FlockGuard {
    pub(crate) fn from_locked_file(file: File) -> Self {
        Self(file)
    }

    pub(crate) fn file_mut(&mut self) -> &mut File {
        &mut self.0
    }

    #[cfg(test)]
    pub(crate) fn file(&self) -> &File {
        &self.0
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}
