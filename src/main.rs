use crate::utils::{get_pe_bitness, get_pe_imports, launched_from_explorer, Bitness};
use anyhow::{anyhow, Result};
use clap::Parser;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

mod cli;
mod utils;

fn main() -> Result<()> {
    // 检查是否从资源管理器启动
    if launched_from_explorer() {
        println!("This is a command line tool.\n\nYou need to open cmd.exe and run it from there.");
        sleep(Duration::from_secs(5));
        return Ok(());
    }

    // 解析命令行参数
    let args = cli::App::parse();

    // 获取导入表
    let mut imports = get_pe_imports(&args.input)?;
    if imports.is_empty() {
        println!("No imports found.");
        return Err(anyhow!("No imports found."));
    }

    // 过滤软件依赖
    if args.only_third_party {
        imports = imports
            .iter()
            .filter(|s| find_soft_dependencies_path(&args.input, s).is_some())
            .cloned()
            .collect::<Vec<_>>();
    }

    // 过滤系统依赖
    if args.only_system {
        imports = imports
            .iter()
            .filter(|s| find_soft_dependencies_path(&args.input, s).is_none())
            .cloned()
            .collect::<Vec<_>>();
    }

    // 处理路径
    if args.resolve {
        // 根据位数处理路径
        let bitness = get_pe_bitness(&args.input)?;
        imports = imports
            .iter()
            .map(|s| {
                if let Some(path) = find_soft_dependencies_path(&args.input, s) {
                    path.to_string_lossy().to_string()
                } else {
                    find_system_dependencies_path(&bitness, s)
                        .to_string_lossy()
                        .to_string()
                }
            })
            .collect::<Vec<_>>()
    }

    // 输出导入表
    for import in imports {
        println!("{}", import);
    }
    Ok(())
}

/// 查找系统依赖的路径
///
/// # 参数
///
/// - `file_path` - PE 文件的路径
/// - `bitness` - PE 文件的位数
/// - `depend_name` - 依赖的库名
///
/// # 返回值
///
/// 返回依赖的路径
fn find_system_dependencies_path(bitness: &Bitness, depend_name: &str) -> PathBuf {
    if bitness == &Bitness::Bit32 {
        // 32 位系统依赖
        utils::get_windows_path()
            .unwrap()
            .join("SysWOW64")
            .join(&depend_name)
    } else {
        // 64 位系统依赖
        utils::get_windows_path()
            .unwrap()
            .join("System32")
            .join(&depend_name)
    }
}

/// 查找软件依赖的路径
///
/// # 参数
///
/// - `file_path` - PE 文件的路径
/// - `depend_name` - 依赖的库名
///
/// # 返回值
///
/// 返回依赖的路径
fn find_soft_dependencies_path(file_path: &Path, depend_name: &str) -> Option<PathBuf> {
    let soft_dep_path = file_path.parent().unwrap().join(&depend_name);
    if soft_dep_path.exists() {
        Some(soft_dep_path)
    } else {
        None
    }
}
