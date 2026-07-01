use std::process::Command;

use crate::utils::configure_hidden_command;

pub fn is_admin() -> Result<bool, String> {
    let mut command = Command::new("powershell");
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "[bool]([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    ]);
    let output = configure_hidden_command(&mut command)
        .output()
        .map_err(|e| format!("检测管理员权限失败：{e}"))?;

    if !output.status.success() {
        return Err("检测管理员权限失败，请确认 PowerShell 可用.".to_string());
    }

    let text = String::from_utf8_lossy(&output.stdout).trim().to_ascii_lowercase();
    Ok(text == "true")
}
