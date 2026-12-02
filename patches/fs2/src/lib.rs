use std::{io, fs::{TryLockError, File}};
pub trait FileExt {
  fn try_lock_exclusive(&self) -> io::Result<()>;
  fn unlock(&self) -> io::Result<()>;
}
impl FileExt for File {
  fn try_lock_exclusive(&self) -> io::Result<()> {
    File::try_lock(self).map_err(|err| match err {
      TryLockError::Error(err) => err,
      TryLockError::WouldBlock => io::Error::new(io::ErrorKind::WouldBlock, "TryLockError::WouldBlock"),
    })
  }
  fn unlock(&self) -> io::Result<()> {
    File::unlock(self)
  }
}
