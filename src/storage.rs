//! Small, synchronous file transactions. Lock a stable sibling, never the file being replaced.
use anyhow::{Context, Result};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::Path,
};

fn open_lock(name: &str) -> Result<File> {
    let root = crate::config::default_veil_home();
    fs::create_dir_all(&root)?;
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join(name))?;
    Ok(f)
}

pub fn try_lock(name: &str) -> Result<File> {
    let f = open_lock(name)?;
    f.try_lock()
        .context("another Veil service is running or the state lock is unavailable")?;
    Ok(f)
}

pub fn lock(name: &str) -> Result<File> {
    let f = open_lock(name)?;
    f.lock().context("cannot acquire Veil state lock")?;
    Ok(f)
}

pub fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("missing parent directory")?;
    if !dir.as_os_str().is_empty() {
        fs::create_dir_all(dir)?;
    }
    if path.is_symlink() {
        anyhow::bail!("refusing to replace symbolic link {}", path.display());
    }
    if let Ok(meta) = path.metadata() {
        anyhow::ensure!(
            !meta.permissions().readonly(),
            "refusing to overwrite read-only file {}",
            path.display()
        );
    }
    let tmp = dir.join(format!(".veil-{:032x}.tmp", rand::random::<u128>()));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(&tmp)?;
    let result = (|| -> Result<()> {
        f.write_all(bytes)?;
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(path) {
            f.set_permissions(meta.permissions())?;
        }
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))?;
        #[cfg(unix)]
        File::open(if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        })?
        .sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
