use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[clap(version)]
#[clap(propagate_version = false)]
#[command(disable_version_flag = false, arg_required_else_help = true)]
pub struct App {
    /// PE file (exe/dll)  to analyze
    #[clap(required = true, value_parser = exist_file_parser)]
    pub input: PathBuf,

    /// Resolve full paths by simulating Windows loader search order
    #[arg(short = 'r', long)]
    pub(crate) resolve: bool,

    /// Only show system dependencies
    #[arg(long, short = 's')]
    pub(crate) only_system: bool,

    /// Only show software dependencies
    #[arg(long, short = 't')]
    pub(crate) only_third_party: bool,
}

/// 用于 clap 参数解析：验证路径必须为已存在文件。
///
/// # 参数:
/// - `s`: 命令行中传入的字符串路径。
///
/// # 返回值:
/// - `Ok(PathBuf)`: 如果字符串成功解析为 PathBuf 且该路径是已存在的文件。
/// - `Err(String)`: 如果解析失败或路径不是已存在的文件，返回错误信息。
fn exist_file_parser(s: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(s);

    if !path.exists() {
        return Err(format!("File not found: {}", path.display()));
    }

    if !path.is_file() {
        return Err(format!("Path is not a file: {}", path.display()));
    }

    Ok(path)
}
