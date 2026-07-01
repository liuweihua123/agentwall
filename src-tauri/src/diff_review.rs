use std::process::Command;

use crate::{
    scanner::FindingRecord,
    utils::{configure_hidden_command, simple_id},
};

pub fn scan_git_diff(project_id: &str, project_path: &str) -> Result<Vec<FindingRecord>, String> {
    let mut git_check_command = Command::new("git");
    git_check_command
        .args(["rev-parse", "--is-inside-work-tree"])
        .current_dir(project_path);
    let git_check = configure_hidden_command(&mut git_check_command)
        .output()
        .map_err(|e| format!("无法检查 Git 仓库状态：{e}"))?;
    if !git_check.status.success() {
        return Err("当前项目不是 Git 仓库。".to_string());
    }

    let mut diff_command = Command::new("git");
    diff_command
        .args(["diff", "--no-ext-diff"])
        .current_dir(project_path);
    let output = configure_hidden_command(&mut diff_command)
        .output()
        .map_err(|e| format!("执行 git diff 失败：{e}"))?;
    let diff = String::from_utf8_lossy(&output.stdout).to_string();
    if diff.trim().is_empty() {
        return Ok(vec![]);
    }

    let rules = vec![
        ("新增 eval", "高", "eval("),
        ("新增 Function 构造执行", "高", "new Function("),
        ("新增 exec", "高", "exec("),
        ("新增 shell 执行", "高", "shell=True"),
        ("新增 child_process", "高", "child_process"),
        ("新增 subprocess", "高", "subprocess"),
        ("新增 os.system", "高", "os.system("),
        ("新增 Runtime.exec", "高", "Runtime.getRuntime().exec"),
        ("新增 requests.post", "中", "requests.post"),
        ("新增 fetch 外部 URL", "中", "fetch(\"http"),
        ("新增 fetch 外部 URL", "中", "fetch('http"),
        ("新增 axios.post", "中", "axios.post"),
        ("新增 process.env", "中", "process.env"),
        ("新增 os.environ", "中", "os.environ"),
        ("新增 dotenv 加载", "中", "dotenv"),
        ("新增 postinstall", "高", "postinstall"),
        ("新增 preinstall", "高", "preinstall"),
        ("新增 prepare 脚本", "高", "\"prepare\""),
        ("关闭 TLS 校验", "高", "rejectUnauthorized: false"),
        ("关闭 TLS 校验", "高", "verify=False"),
        ("关闭 TLS 校验", "高", "NODE_TLS_REJECT_UNAUTHORIZED=0"),
        ("关闭证书校验", "高", "check_hostname = False"),
        ("硬编码 Bearer Token", "高", "bearer "),
        ("硬编码 Basic Auth", "高", "basic "),
        ("可疑混淆代码", "高", "atob("),
        ("可疑混淆代码", "高", "fromCharCode"),
        ("可疑编码执行", "高", "base64.b64decode"),
        ("新增动态导入", "中", "import("),
    ];

    let mut file_path = "未知文件".to_string();
    let mut findings = Vec::new();
    for (index, line) in diff.lines().enumerate() {
        if let Some(value) = line.strip_prefix("+++ b/") {
            file_path = value.to_string();
        }
        if !line.starts_with('+') || line.starts_with("+++") {
            continue;
        }
        for (title, level, needle) in &rules {
            if line.to_lowercase().contains(&needle.to_lowercase()) {
                findings.push(FindingRecord {
                    id: simple_id("finding"),
                    project_id: project_id.to_string(),
                    finding_type: "Diff 审查".to_string(),
                    file_path: file_path.clone(),
                    line: Some(index as i64 + 1),
                    risk_level: (*level).to_string(),
                    title: (*title).to_string(),
                    description: format!("Diff 中发现 `{needle}`，可能引入新的安全风险。"),
                    recommendation: "请确认业务必要性，并结合策略中心复核后再提交。".to_string(),
                    snippet: Some(line.chars().take(160).collect()),
                });
            }
        }

        if line.len() > 180 && line.chars().all(|ch| ch.is_ascii_alphanumeric() || "+/=_-".contains(ch)) {
            findings.push(FindingRecord {
                id: simple_id("finding"),
                project_id: project_id.to_string(),
                finding_type: "Diff 审查".to_string(),
                file_path: file_path.clone(),
                line: Some(index as i64 + 1),
                risk_level: "中".to_string(),
                title: "可疑长编码字符串".to_string(),
                description: "Diff 中新增了较长的编码字符串，可能需要人工确认用途。".to_string(),
                recommendation: "检查是否为混淆代码、凭证或压缩后的可执行片段。".to_string(),
                snippet: Some(line.chars().take(160).collect()),
            });
        }
    }

    Ok(findings)
}
