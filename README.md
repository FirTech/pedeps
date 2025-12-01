# PEDeps

[简体中文](README.zh.md) [English](README.md)

A command-line tool written in Rust that analyzes PE (Portable Executable) files and lists their dependencies. It can
analyze both EXE and DLL files on Windows systems.

## Features

- Analyze PE files (EXE/DLL) and list their dependencies
- Filter between system dependencies and third-party dependencies
- Resolve full paths by simulating Windows loader search order
- Support for both 32-bit and 64-bit PE files
- User-friendly command-line interface

## Usage

### Basic Usage

```
pedeps.exe <PE_FILE> [OPTIONS]
```

### Options

- `-r, --resolve`: Resolve full paths by simulating Windows loader search order
- `-s, --only-system`: Only show system dependencies
- `-t, --only-third-party`: Only show third-party dependencies

### Examples

1. List all dependencies of a PE file:
   ```
   pedeps.exe C:\Windows\System32\notepad.exe
   ```

2. List only system dependencies:
   ```
   pedeps.exe --only-system C:\Windows\System32\notepad.exe
   ```

3. List only third-party dependencies:
   ```
   pedeps.exe --only-third-party C:\Program Files\MyApp\app.exe
   ```

4. Resolve full paths for all dependencies:
   ```
   pedeps.exe --resolve C:\Windows\System32\notepad.exe
   ```

## Technical Details

This tool works by:

1. Parsing the PE file headers to determine the file format (32-bit or 64-bit)
2. Extracting the import table to identify all DLL dependencies
3. Optionally filtering dependencies based on whether they are system or third-party libraries
4. Optionally resolving full paths by simulating the Windows DLL search order

## Dependencies

This project is built with the following Rust crates:

- `clap`: Command-line argument parsing
- `goblin`: PE file parsing
- `memmap2`: Memory mapping for efficient file access
- `anyhow`: Error handling
- `windows`: Windows API bindings
- `vc-ltl`: Visual C++ LTL (Link Time Library)

## License

This project is licensed under the terms specified in the LICENSE file.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.