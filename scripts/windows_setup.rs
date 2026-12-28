//! Standalone, current-user Windows installer. Built after the release CLI.
#![cfg_attr(not(test), windows_subsystem = "windows")]
use std::{
    env, fs,
    io::{self, Write},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

const EXE: &[u8] = include_bytes!(env!("VEIL_RELEASE"));
const NO_WINDOW: u32 = 0x08000000;

#[cfg(not(test))]
#[link(name = "user32")]
extern "system" {
    fn MessageBoxW(
        window: *mut std::ffi::c_void,
        text: *const u16,
        title: *const u16,
        flags: u32,
    ) -> i32;
}
#[cfg(not(test))]
fn dialog(body: &str, flags: u32) -> i32 {
    let title: Vec<_> = "Veil Desktop\0".encode_utf16().collect();
    let text: Vec<_> = body.encode_utf16().chain([0]).collect();
    // Both UTF-16 buffers are NUL terminated and live until the modal dialog returns.
    unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), flags) }
}
fn directory(name: &str) -> io::Result<PathBuf> {
    env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::other(format!("Missing Windows folder {name}")))
}
fn shortcut(target: &Path, link: &Path) -> io::Result<()> {
    let ps = directory("SystemRoot")?.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = r#"
$ErrorActionPreference='Stop'
$expected = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $env:VEIL_DESKTOP_TARGET).ProviderPath)
$shell = New-Object -ComObject WScript.Shell
if (!(Test-Path -LiteralPath $env:VEIL_DESKTOP_LINK)) {
$link = $shell.CreateShortcut($env:VEIL_DESKTOP_LINK)
$link.TargetPath = $expected
$link.Arguments = 'dashboard --tray'
$link.WorkingDirectory = [IO.Path]::GetDirectoryName($expected)
$link.WindowStyle = 7
$link.Description = 'Open the Veil dashboard'
$link.Save()
}
$check = $shell.CreateShortcut($env:VEIL_DESKTOP_LINK)
if ([string]::IsNullOrWhiteSpace($check.TargetPath) -or !(Test-Path -LiteralPath $check.TargetPath)) {exit 1}
$actual = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $check.TargetPath).ProviderPath)
if (![string]::Equals($actual, $expected, [StringComparison]::OrdinalIgnoreCase) -or $check.Arguments -ne 'dashboard --tray') {exit 1}
"#;
    let ok = Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("VEIL_DESKTOP_LINK", link)
        .env("VEIL_DESKTOP_TARGET", target)
        .creation_flags(NO_WINDOW)
        .status()?;
    if !ok.success() || !link.is_file() {
        return Err(io::Error::other(
            "Could not create the Start menu shortcut.",
        ));
    }
    Ok(())
}
fn install(folder: &Path, menu: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(folder)?;
    fs::create_dir_all(menu)?;
    let target = folder.join("veil.exe");
    let link = menu.join("Veil Desktop.lnk");
    if folder.is_symlink() || target.is_symlink() || link.is_symlink() {
        return Err(io::Error::other(
            "Unexpected link at the install location. No files replaced.",
        ));
    }
    let already = target.try_exists()?;
    if already && fs::read(&target)? != EXE {
        return Err(io::Error::other("A different Veil Desktop build is installed. Close it and keep a copy of its executable before replacing it. This installer will not overwrite it."));
    }
    if link.try_exists()? {
        if already {
            shortcut(&target, &link)?;
            return Ok(target);
        }
        return Err(io::Error::other(
            "An existing Veil Desktop shortcut was left unchanged. Rename it before installing.",
        ));
    }
    if !already {
        let mut file = fs::File::create_new(&target)?;
        let written = file.write_all(EXE).and_then(|_| file.sync_all());
        drop(file);
        if written.is_err() || !fs::read(&target).is_ok_and(|bytes| bytes == EXE) {
            let _ = fs::remove_file(&target);
            return Err(io::Error::other(
                "Could not save and verify Veil. Check available disk space.",
            ));
        }
    }
    if let Err(error) = shortcut(&target, &link) {
        if !already {
            let _ = fs::remove_file(&target);
        }
        return Err(error);
    }
    Ok(target)
}
#[cfg(not(test))]
fn run() -> io::Result<()> {
    let folder = directory("LOCALAPPDATA")?.join(r"Programs\Veil Desktop");
    let menu = directory("APPDATA")?.join(r"Microsoft\Windows\Start Menu\Programs");
    if dialog(&format!("Install Veil Desktop for your Windows account?\n\nThis saves the app to {} and adds a Start menu shortcut. It then opens guided setup in your browser.\n\nYour existing command-line installation, certificates, editor settings and login settings will stay unchanged.",folder.display()),0x41)!=1 {return Ok(())}
    let target = install(&folder, &menu)?;
    Command::new(target)
        .args(["dashboard", "--tray"])
        .current_dir(folder)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(NO_WINDOW)
        .spawn()?;
    Ok(())
}
#[cfg(not(test))]
fn main() {
    if let Err(error) = run() {
        dialog(&format!("Setup could not finish.\n\n{error}"), 0x10);
        std::process::exit(1)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_install_and_reinstall() {
        let dir = env::temp_dir().join(format!("veil-setup-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let app = dir.join("Veil Desktop");
        let menu = dir.join("test menu");
        let target = install(&app, &menu).unwrap();
        assert_eq!(fs::read(&target).unwrap().as_slice().len(), EXE.len());
        assert_eq!(install(&app, &menu).unwrap(), target);
        fs::write(&target, "existing build").unwrap();
        assert!(install(&app, &menu).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"existing build");
        fs::remove_file(&target).unwrap();
        assert!(install(&app, &menu).is_err());
        fs::remove_file(menu.join("Veil Desktop.lnk")).unwrap();
        fs::remove_dir(menu).unwrap();
        fs::remove_dir(app).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn install_handles_windows_short_path() {
        let dir = env::temp_dir().join(format!("VeilLongRunnerNameTest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let ps = directory("SystemRoot")
            .unwrap()
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let out = Command::new(ps)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(New-Object -ComObject Scripting.FileSystemObject).GetFolder($env:VEIL_TEST_DIR).ShortPath",
            ])
            .env("VEIL_TEST_DIR", &dir)
            .output()
            .unwrap();
        assert!(out.status.success());
        let short_dir = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        let app = short_dir.join("Veil Desktop");
        let menu = short_dir.join("Start Menu");
        let target = install(&app, &menu).unwrap();
        assert_eq!(fs::read(&target).unwrap().as_slice().len(), EXE.len());
        assert_eq!(install(&app, &menu).unwrap(), target);
        let _ = fs::remove_dir_all(&dir);
    }
}
