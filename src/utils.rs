use anyhow::{anyhow, Context, Result};
use goblin::Object;
use memmap2::Mmap;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::{collections::HashSet, fs::File, path::Path};
use windows::core::BOOL;
use windows::Win32::Foundation::{CloseHandle, MAX_PATH};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId, IsWow64Process};

/// PE 文件的位数
#[derive(Debug, PartialEq, Eq)]
pub enum Bitness {
    /// 32 位 PE 文件（PE32）
    Bit32,
    /// 64 位 PE 文件（PE32+）
    Bit64,
}

/// 返回当前进程的父进程 PID
fn get_parent_pid(pid: u32) -> windows::core::Result<u32> {
    unsafe {
        // 全进程快照
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?;
        if h.is_invalid() {
            return Err(windows::core::Error::from_thread());
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        // 枚举第一个
        Process32FirstW(h, &mut entry)?;
        loop {
            if entry.th32ProcessID == pid {
                let _ = CloseHandle(h);
                return Ok(entry.th32ParentProcessID);
            }
            if Process32NextW(h, &mut entry).is_err() {
                break;
            }
        }
        let _ = CloseHandle(h);
        Err(windows::core::Error::from_thread())
    }
}

/// 给定 PID，返回进程名（不含路径），如 "explorer.exe"
fn get_process_name(pid: u32) -> windows::core::Result<String> {
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?;
        if h.is_invalid() {
            return Err(windows::core::Error::from_thread());
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        Process32FirstW(h, &mut entry)?;
        loop {
            if entry.th32ProcessID == pid {
                // 找到第一个 NUL 终止符
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(MAX_PATH as usize);
                let name = OsString::from_wide(&entry.szExeFile[..len])
                    .into_string()
                    .map_err(|_| windows::core::Error::from_thread())?;
                let _ = CloseHandle(h);
                return Ok(name);
            }
            if Process32NextW(h, &mut entry).is_err() {
                break;
            }
        }
        let _ = CloseHandle(h);
        Err(windows::core::Error::from_thread())
    }
}

/// 检查父进程名是否为 explorer.exe
pub fn launched_from_explorer() -> bool {
    let self_pid = unsafe { GetCurrentProcessId() };
    if let Ok(ppid) = get_parent_pid(self_pid)
        && let Ok(name) = get_process_name(ppid)
    {
        return name.eq_ignore_ascii_case("explorer.exe");
    }
    false
}

/// 获取指定 PE 文件的“位数”（32 位或 64 位）
///
/// # 参数
/// - `pe_path`：PE 文件的路径，可以是 `&str` 或任何能转换为 `&Path` 的类型。
///
/// # 返回值
/// - `Ok(Bitness::Bit32)`：如果 PE 是 32 位（PE32）
/// - `Ok(Bitness::Bit64)`：如果 PE 是 64 位（PE32+）
/// - `Err(...)`：如果打开文件失败、内存映射失败、或此文件根本不是合法的 PE。
pub fn get_pe_bitness<P: AsRef<Path>>(pe_path: P) -> Result<Bitness> {
    // 只打开文件句柄，不一次性读入所有内容
    let file = File::open(&pe_path)?;

    // 使用 unsafe 内存映射整个文件（只在访问时触发实际 I/O）
    let mmap = unsafe { Mmap::map(&file)? };

    // 解析映射切片：如果是 PE，就根据 OptionalHeader.standard_fields.magic 判断位数
    match Object::parse(&mmap)? {
        Object::PE(pe) => {
            // optional_header 存在时，读取 magic 判断是 PE32 (0x10b) 还是 PE32+ (0x20b)
            if let Some(optional_header) = &pe.header.optional_header {
                let magic = optional_header.standard_fields.magic;
                match magic {
                    0x10b => Ok(Bitness::Bit32), // IMAGE_NT_OPTIONAL_HDR32_MAGIC
                    0x20b => Ok(Bitness::Bit64), // IMAGE_NT_OPTIONAL_HDR64_MAGIC
                    _ => Err(anyhow!(
                        "Unrecognized PE OptionalHeader.magic: 0x{:x}",
                        magic
                    )),
                }
            } else {
                // 如果没有 OptionalHeader，就不是合法的 PE 可执行
                Err(anyhow!(
                    "`{}` does not have OptionalHeader, cannot determine bitness.",
                    pe_path.as_ref().display()
                ))
            }
        }
        _ => {
            // 不是合法的 PE 文件
            Err(anyhow!(
                "`{}` is not a valid PE file.",
                pe_path.as_ref().display()
            ))
        }
    }
}

/// 解析给定 PE 文件的导入表，返回去重后的 DLL 名称列表。
///
/// # 参数
/// - `pe_path`：PE 文件的路径，可以是 `&str` 或任何能转换为 `&Path` 的类型。
///
/// # 返回值
/// - `Ok(Vec<String>)`：返回该 PE 所依赖的 DLL 名称列表（去重）。
/// - `Err(...)`：如果文件无法打开、内存映射失败、或不是合法的 PE 文件，则返回错误。
pub fn get_pe_imports<P: AsRef<Path>>(pe_path: P) -> Result<Vec<String>> {
    // 只打开文件句柄，不一次性读入所有内容
    let file = File::open(&pe_path)
        .with_context(|| format!("Open file failed: {}", pe_path.as_ref().display()))?;

    // 使用 unsafe 内存映射整个文件（只在访问时触发实际 I/O）
    let mmap = unsafe {
        Mmap::map(&file)
            .with_context(|| format!("Map file failed: {}", pe_path.as_ref().display()))?
    };

    // 解析映射切片：如果是 PE，就收集导入表中的 DLL 名称
    match Object::parse(&mmap)? {
        Object::PE(pe) => {
            let mut seen = HashSet::new();
            let mut dlls = Vec::new();
            for import in &pe.imports {
                // import.dll 是 String 类型，例如 "KERNEL32.dll"
                if seen.insert(import.dll) {
                    dlls.push(import.dll.to_string());
                }
            }
            Ok(dlls)
        }
        _ => {
            // 不是合法的 PE 文件
            Err(anyhow!(
                "`{}` is not a valid PE file.",
                pe_path.as_ref().display()
            ))
        }
    }
}

/// 判断是否运行在64位系统中
///
/// # 返回值
/// - `Ok(true)`: 运行在64位系统中
/// - `Ok(false)`: 运行在32位系统中
/// - `Err(...)`：获取系统信息失败
///
/// # 说明
/// - 此函数通过查询当前进程是否为WOW64进程来判断是否运行在64位系统中。
/// - 仅当本进程为 32-bit 编译时才需要判断（64-bit 编译的进程上 IsWow64Process 返回 false）
pub fn is_running_under_wow64() -> Result<bool, windows::core::Error> {
    // 仅当本进程为 32-bit 编译时才需要判断（64-bit 编译的进程上 IsWow64Process 返回 false）
    unsafe {
        let mut wow64: BOOL = BOOL(0);
        IsWow64Process(GetCurrentProcess(), &mut wow64)?;
        Ok(wow64.as_bool())
    }
}

/// 获取系统目录路径
///
/// # 返回值
/// - `Ok(PathBuf)`: 系统目录路径
/// - `Err(...)`：获取系统目录失败
pub fn get_system_path() -> Result<PathBuf> {
    unsafe {
        // 首先获取所需的缓冲区大小
        let size = GetSystemDirectoryW(None);
        if size > 0 {
            // 创建足够大的缓冲区
            let mut buffer = vec![0u16; size as usize];
            // 再次调用以获取实际路径
            let result = GetSystemDirectoryW(Some(&mut buffer));
            if result > 0 {
                // 转换为字符串并输出
                let system_dir = String::from_utf16_lossy(&buffer[..result as usize]);
                Ok(PathBuf::from(system_dir))
            } else {
                Err(anyhow!("Failed to get system directory"))
            }
        } else {
            Err(anyhow!("Failed to get system directory size"))
        }
    }
}

/// 获取Windows目录路径
///
/// # 返回值
/// - `Ok(PathBuf)`: Windows目录路径
/// - `Err(...)`：获取Windows目录失败
pub fn get_windows_path() -> Result<PathBuf> {
    unsafe {
        // 首先获取所需的缓冲区大小
        let size = GetWindowsDirectoryW(None);
        if size > 0 {
            // 创建足够大的缓冲区
            let mut buffer = vec![0u16; size as usize];
            // 再次调用以获取实际路径
            let result = GetWindowsDirectoryW(Some(&mut buffer));
            if result > 0 {
                // 转换为字符串并输出
                let system_dir = String::from_utf16_lossy(&buffer[..result as usize]);
                Ok(PathBuf::from(system_dir))
            } else {
                Err(anyhow!("Failed to get windows directory"))
            }
        } else {
            Err(anyhow!("Failed to get windows directory size"))
        }
    }
}
