# PEDeps

[简体中文](README.zh.md) [English](README.md)

一个用Rust编写的命令行工具，用于分析PE（Portable Executable）文件并列出其依赖项。它可以分析Windows系统上的EXE和DLL文件。

## 功能特性

- 分析PE文件（EXE/DLL）并列出其依赖项
- 过滤系统依赖和第三方依赖
- 通过模拟Windows加载器搜索顺序解析完整路径
- 支持32位和64位PE文件
- 用户友好的命令行界面

## 使用方法

### 基本用法

```
pedeps.exe <PE文件> [选项]
```

### 选项

- `-r, --resolve`: 通过模拟Windows加载器搜索顺序解析完整路径
- `-s, --only-system`: 仅显示系统依赖
- `-t, --only-third-party`: 仅显示第三方依赖

### 示例

1. 列出PE文件的所有依赖：
   ```
   pedeps.exe C:\Windows\System32\notepad.exe
   ```

2. 仅列出系统依赖：
   ```
   pedeps.exe --only-system C:\Windows\System32\notepad.exe
   ```

3. 仅列出第三方依赖：
   ```
   pedeps.exe --only-third-party C:\Program Files\MyApp\app.exe
   ```

4. 解析所有依赖的完整路径：
   ```
   pedeps.exe --resolve C:\Windows\System32\notepad.exe
   ```

## 技术细节

此工具的工作原理：

1. 解析PE文件头以确定文件格式（32位或64位）
2. 提取导入表以识别所有DLL依赖项
3. 可选地根据依赖项是系统库还是第三方库进行过滤
4. 可选地通过模拟Windows DLL搜索顺序解析完整路径

## 依赖项

此项目使用以下Rust crate构建：

- `clap`: 命令行参数解析
- `goblin`: PE文件解析
- `memmap2`: 高效文件访问的内存映射
- `anyhow`: 错误处理
- `windows`: Windows API绑定
- `vc-ltl`: Visual C++ LTL（链接时库）

## 许可证

此项目根据LICENSE文件中指定的条款获得许可。

## 贡献

欢迎贡献！请随时提交Pull Request。