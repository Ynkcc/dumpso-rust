use anyhow::{anyhow, Context, Result};
use clap::Parser;
use colored::*;
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;

/// Android SO Dumper - Rust Native Version
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Target process name or package name
    #[arg(short = 'n', long)]
    process_name: Option<String>,

    /// Target process PID
    #[arg(short = 'p', long)]
    pid: Option<u32>,

    /// Target SO name (e.g., libil2cpp.so)
    #[arg(short = 't', long)]
    target_so: String,

    /// Use SoFixer instead of fixso
    #[arg(short = 's', long)]
    use_sofixer: bool,

    /// Architecture (arm/arm64), auto-detect if not specified
    #[arg(short = 'a', long)]
    arch: Option<String>,
}

struct ProcessGuard {
    pid: Pid,
}

impl ProcessGuard {
    fn new(pid: u32) -> Result<Self> {
        let pid = Pid::from_raw(pid as i32);
        log_info(&format!("Suspending process {}", pid));
        kill(pid, Signal::SIGSTOP).context("Failed to suspend process")?;
        Ok(Self { pid })
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        log_info(&format!("Resuming process {}", self.pid));
        let _ = kill(self.pid, Signal::SIGCONT);
    }
}

fn main() -> Result<()> {
    let args = Args::parse();

    // 检查是否有 root 权限
    if unsafe { libc::geteuid() } != 0 {
        log_error("This tool requires root privileges!");
        std::process::exit(1);
    }

    // 获取 PID
    let pid = match (args.pid, args.process_name) {
        (Some(p), None) => p,
        (None, Some(ref name)) => get_pid_by_name(name)?,
        _ => {
            log_error("Please specify either --pid or --process-name");
            std::process::exit(1);
        }
    };

    log_info(&format!("Target PID: {}", pid));

    // 自动检测架构
    let arch = if let Some(a) = args.arch {
        a
    } else {
        detect_arch(pid)?
    };
    log_info(&format!("Architecture: {}", arch));

    // 挂起进程
    let _guard = ProcessGuard::new(pid)?;

    // 执行 dump
    dump_so(pid, &args.target_so, &arch, args.use_sofixer)?;

    log_success("Done!");
    Ok(())
}

fn detect_arch(pid: u32) -> Result<String> {
    let maps = fs::read_to_string(format!("/proc/{}/maps", pid))?;
    if maps.contains("/system/lib64/") || maps.contains("linker64") {
        Ok("arm64".to_string())
    } else {
        Ok("arm".to_string())
    }
}

fn get_pid_by_name(name: &str) -> Result<u32> {
    let output = Command::new("pidof")
        .arg(name)
        .output()
        .context("Failed to execute pidof")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let pids: Vec<&str> = stdout.trim().split_whitespace().collect();

    if pids.is_empty() {
        return Err(anyhow!("Process not found: {}", name));
    }

    if pids.len() > 1 {
        log_warn(&format!(
            "Multiple PIDs found: {}. Using first one.",
            pids.join(", ")
        ));
    }

    pids[0].parse().context("Failed to parse PID")
}

fn dump_so(pid: u32, target_so: &str, arch: &str, use_sofixer: bool) -> Result<()> {
    // 1. 获取目标 SO 的内存范围
    let (target_base, target_end) = get_module_range(pid, target_so)?;
    let maps_size = target_end - target_base;
    log_info(&format!(
        "Target SO: base=0x{:x}, end=0x{:x}, maps size={}",
        target_base, target_end, maps_size
    ));

    // 2. 优先从内存中的 ELF program headers 计算模块大小（版本无关）
    let mut target_size = match get_module_size_from_phdr(pid, target_base, arch) {
        Ok(sz) => {
            log_info(&format!("Module size from phdr: {}", sz));
            sz
        }
        Err(e) => {
            log_warn(&format!(
                "phdr parse failed ({}), using maps span size",
                e
            ));
            maps_size
        }
    };
    // phdr 大小不应超出 maps 实际映射范围，否则 dump 时会读到未映射页
    if target_size > maps_size {
        log_warn(&format!(
            "phdr size ({}) exceeds maps span ({}), clamping",
            target_size, maps_size
        ));
        target_size = maps_size;
    }

    // 3. Dump 内存
    log_info("Dumping memory...");
    let dump_path = format!("{}_dump.so", target_so.trim_end_matches(".so"));
    dump_memory(pid, target_base, target_size, &dump_path)?;

    // 4. 修复 SO
    log_info("Fixing SO...");
    let base_hex = format!("0x{:x}", target_base);
    let fixed_path = format!(
        "{}_{}_{}_{}.so",
        target_so.trim_end_matches(".so"),
        base_hex,
        target_size,
        "fix"
    );

    if use_sofixer {
        fix_with_sofixer(arch, &dump_path, &base_hex, &fixed_path)?;
    } else {
        fix_with_fixso(arch, &dump_path, &base_hex, &fixed_path)?;
    }

    // 5. 修复工具可能把 e_entry 写成绝对加载基址（DYN 文件应为相对地址），越界时归零
    fix_entry_point(&fixed_path, target_size)?;

    log_success(&format!("Fixed SO saved to: {}", fixed_path));

    // 清理临时文件
    let _ = fs::remove_file(&dump_path);

    Ok(())
}

/// 读取目标模块内存中的 ELF header / program headers，返回所有 PT_LOAD 的 vaddr+memsz 最大值
fn get_module_size_from_phdr(pid: u32, base: u64, arch: &str) -> Result<u64> {
    let is64 = arch == "arm64";
    let (ehdr_size, phoff_off, phentsize_off, phnum_off) = if is64 {
        (64usize, 0x20usize, 0x36usize, 0x38usize)
    } else {
        (52usize, 0x1cusize, 0x2ausize, 0x2cusize)
    };

    let hdr = read_bytes(pid, base, ehdr_size)?;
    if &hdr[0..4] != b"\x7fELF" {
        return Err(anyhow!("invalid ELF magic at base 0x{:x}", base));
    }

    let (phoff, phentsize, phnum) = if is64 {
        (
            u64::from_le_bytes(hdr[phoff_off..phoff_off + 8].try_into()?),
            u16::from_le_bytes(hdr[phentsize_off..phentsize_off + 2].try_into()?) as u64,
            u16::from_le_bytes(hdr[phnum_off..phnum_off + 2].try_into()?) as u64,
        )
    } else {
        (
            u32::from_le_bytes(hdr[phoff_off..phoff_off + 4].try_into()?) as u64,
            u16::from_le_bytes(hdr[phentsize_off..phentsize_off + 2].try_into()?) as u64,
            u16::from_le_bytes(hdr[phnum_off..phnum_off + 2].try_into()?) as u64,
        )
    };
    if phnum == 0 || phnum > 128 || phentsize == 0 {
        return Err(anyhow!("invalid phdr table (num={}, size={})", phnum, phentsize));
    }

    let phdr_size = if is64 { 56usize } else { 32usize };
    let mut end: u64 = 0;
    for i in 0..phnum {
        let ph = read_bytes(pid, base + phoff + i * phentsize, phdr_size)?;
        let p_type = u32::from_le_bytes(ph[0..4].try_into()?);
        if p_type != 1 {
            continue; // PT_LOAD
        }
        let (vaddr, memsz) = if is64 {
            (
                u64::from_le_bytes(ph[0x10..0x18].try_into()?),
                u64::from_le_bytes(ph[0x28..0x30].try_into()?),
            )
        } else {
            (
                u32::from_le_bytes(ph[0x8..0xc].try_into()?) as u64,
                u32::from_le_bytes(ph[0x14..0x18].try_into()?) as u64,
            )
        };
        end = end.max(vaddr + memsz);
    }

    if end == 0 {
        return Err(anyhow!("no PT_LOAD segment found"));
    }
    Ok(end)
}

/// e_entry 是相对地址，超出镜像大小说明修复工具写入了绝对基址之类的无效值，归零
fn fix_entry_point(path: &str, image_size: u64) -> Result<()> {
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    let mut hdr = [0u8; 64];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"\x7fELF" {
        return Ok(()); // 非 ELF，交给调用方已有的错误处理
    }
    let is64 = hdr[4] == 2;
    let entry_size = if is64 { 8usize } else { 4usize };
    let entry = if is64 {
        u64::from_le_bytes(hdr[0x18..0x20].try_into()?)
    } else {
        u32::from_le_bytes(hdr[0x18..0x1c].try_into()?) as u64
    };
    if entry != 0 && entry >= image_size {
        f.seek(SeekFrom::Start(0x18))?;
        f.write_all(&vec![0u8; entry_size])?;
        log_info(&format!("Fixed invalid e_entry 0x{:x} -> 0", entry));
    }
    Ok(())
}

fn get_module_range(pid: u32, module_name: &str) -> Result<(u64, u64)> {
    let maps = fs::read_to_string(format!("/proc/{}/maps", pid))?;
    let lines: Vec<&str> = maps.lines().filter(|l| l.contains(module_name)).collect();

    if lines.is_empty() {
        return Err(anyhow!("Module {} not found", module_name));
    }

    let first_line = lines.first().unwrap();
    let last_line = lines.last().unwrap();

    let base = first_line.split_whitespace().next().unwrap().split('-').next().unwrap();
    let end = last_line.split_whitespace().next().unwrap().split('-').nth(1).unwrap();

    Ok((u64::from_str_radix(base, 16)?, u64::from_str_radix(end, 16)?))
}

fn read_bytes(pid: u32, addr: u64, size: usize) -> Result<Vec<u8>> {
    let mut file = File::open(format!("/proc/{}/mem", pid))?;
    file.seek(SeekFrom::Start(addr))?;
    let mut buffer = vec![0u8; size];
    file.read_exact(&mut buffer)?;
    Ok(buffer)
}

fn dump_memory(pid: u32, base: u64, size: u64, output: &str) -> Result<()> {
    let data = read_bytes(pid, base, size as usize)?;
    fs::write(output, data)?;
    log_success(&format!("Dumped {} bytes to {}", size, output));
    Ok(())
}

/// 按顺序查找修复工具：当前目录 -> 可执行文件所在目录 -> PATH
fn find_tool(name: &str) -> String {
    let local = format!("./{}", name);
    if Path::new(&local).exists() {
        return local;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            // 覆盖 cargo 布局（target/release -> 仓库根）及工具与二进制同目录的部署方式
            for anc in dir.ancestors().take(4) {
                let p = anc.join(name);
                if p.exists() {
                    return p.to_string_lossy().into_owned();
                }
            }
        }
    }
    name.to_string()
}

fn fix_with_fixso(arch: &str, dump_path: &str, base: &str, output: &str) -> Result<()> {
    let fixso_bin = if arch == "arm64" { "fixso64" } else { "fixso32" };
    let fixso_path = find_tool(fixso_bin);

    let status = Command::new(&fixso_path)
        .args(&[dump_path, base, output])
        .status()
        .context(format!("Failed to execute {}", fixso_path))?;

    if !status.success() {
        return Err(anyhow!("fixso failed"));
    }

    Ok(())
}

fn fix_with_sofixer(arch: &str, dump_path: &str, base: &str, output: &str) -> Result<()> {
    let sofixer_bin = if arch == "arm64" {
        "SoFixer64"
    } else {
        "SoFixer32"
    };
    let sofixer_path = find_tool(sofixer_bin);

    let status = Command::new(&sofixer_path)
        .args(&["-m", base, "-s", dump_path, "-o", output])
        .status()
        .context(format!("Failed to execute {}", sofixer_path))?;

    if !status.success() {
        return Err(anyhow!("SoFixer failed"));
    }

    Ok(())
}

// 日志辅助函数
fn log_info(msg: &str) {
    println!("{} {}", "[*]".blue().bold(), msg);
}

fn log_warn(msg: &str) {
    println!("{} {}", "[!]".yellow().bold(), msg);
}

fn log_error(msg: &str) {
    eprintln!("{} {}", "[-]".red().bold(), msg);
}

fn log_success(msg: &str) {
    println!("{} {}", "[+]".green().bold(), msg);
}
