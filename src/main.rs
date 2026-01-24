use anyhow::{anyhow, Context, Result};
use clap::Parser;
use colored::*;
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use regex::Regex;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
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
    // 1. 获取 solist 偏移
    let linker_name = if arch == "arm64" {
        "linker64"
    } else {
        "linker"
    };

    log_info("Parsing linker symbols...");
    let solist_offset = get_solist_offset(linker_name)?;
    log_info(&format!("solist offset: 0x{:x}", solist_offset));

    // 2. 获取 linker 基址
    let linker_base = get_module_base(pid, linker_name)?;
    log_info(&format!("linker base: 0x{:x}", linker_base));

    let solist_addr = linker_base + solist_offset;
    log_info(&format!("solist address: 0x{:x}", solist_addr));

    // 3. 获取目标 SO 的内存范围
    let (target_base, target_end) = get_module_range(pid, target_so)?;
    let target_size = target_end - target_base;
    log_info(&format!(
        "Target SO: base=0x{:x}, end=0x{:x}, size={}",
        target_base, target_end, target_size
    ));

    // 4. 读取 solist 头指针
    let solist_head = read_ptr(pid, solist_addr, arch)?;
    log_info(&format!("solist head: 0x{:x}", solist_head));

    // 5. 遍历 soinfo 链表
    let ptr_size = if arch == "arm64" { 8 } else { 4 };
    let off_next = 0x28usize;

    // 读取第一个 soinfo
    let first_soinfo = read_bytes(pid, solist_head, 256)?;
    let soinfo_next = if arch == "arm64" {
        u64::from_le_bytes(first_soinfo[off_next..off_next + 8].try_into()?)
    } else {
        u32::from_le_bytes(first_soinfo[off_next..off_next + 4].try_into()?) as u64
    };

    log_info(&format!("First soinfo next: 0x{:x}", soinfo_next));

    // 读取大块 soinfo 数据用于搜索
    let soinfo_data = read_bytes(pid, soinfo_next, 256 * 1024)?;

    // 搜索目标基址
    let target_pattern = target_base.to_le_bytes();
    let mut soinfo_size = 0u64;

    for i in 0..soinfo_data.len() - ptr_size {
        if &soinfo_data[i..i + ptr_size] == &target_pattern[..ptr_size] {
            let offset = i + ptr_size;
            if offset + ptr_size <= soinfo_data.len() {
                soinfo_size = if arch == "arm64" {
                    u64::from_le_bytes(soinfo_data[offset..offset + 8].try_into()?)
                } else {
                    u32::from_le_bytes(soinfo_data[offset..offset + 4].try_into()?) as u64
                };
                log_info(&format!("Found soinfo_size from linker: {}", soinfo_size));
                break;
            }
        }
    }

    // 如果大小不合理，使用 maps 计算的大小
    if soinfo_size == 0 || soinfo_size > target_size * 10 {
        log_warn(&format!(
            "soinfo_size ({}) invalid, using maps size ({})",
            soinfo_size, target_size
        ));
        soinfo_size = target_size;
    }

    // 6. Dump 内存
    log_info("Dumping memory...");
    let dump_path = format!("{}_dump.so", target_so.trim_end_matches(".so"));
    dump_memory(pid, target_base, soinfo_size, &dump_path)?;

    // 7. 修复 SO
    log_info("Fixing SO...");
    let base_hex = format!("0x{:x}", target_base);
    let fixed_path = format!(
        "{}_{}_{}_{}.so",
        target_so.trim_end_matches(".so"),
        base_hex,
        soinfo_size,
        "fix"
    );

    if use_sofixer {
        fix_with_sofixer(arch, &dump_path, &base_hex, &fixed_path)?;
    } else {
        fix_with_fixso(arch, &dump_path, &base_hex, &fixed_path)?;
    }

    log_success(&format!("Fixed SO saved to: {}", fixed_path));

    // 清理临时文件
    let _ = fs::remove_file(&dump_path);

    Ok(())
}

fn get_solist_offset(linker_name: &str) -> Result<u64> {
    let output = Command::new("readelf")
        .args(&["-s", &format!("/system/bin/{}", linker_name)])
        .output()
        .context("Failed to execute readelf")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let re = Regex::new(r"([0-9a-f]+)\s+\d+\s+OBJECT.*__dl__ZL6solist")?;

    if let Some(cap) = re.captures(&stdout) {
        let offset_str = &cap[1];
        Ok(u64::from_str_radix(offset_str, 16)?)
    } else {
        Err(anyhow!("Failed to find solist symbol in linker"))
    }
}

fn get_module_base(pid: u32, module_name: &str) -> Result<u64> {
    let maps = fs::read_to_string(format!("/proc/{}/maps", pid))?;
    for line in maps.lines() {
        if line.contains(module_name) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if let Some(addr_range) = parts.first() {
                let base_str = addr_range.split('-').next().unwrap();
                return Ok(u64::from_str_radix(base_str, 16)?);
            }
        }
    }
    Err(anyhow!("Module {} not found in maps", module_name))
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

fn read_ptr(pid: u32, addr: u64, arch: &str) -> Result<u64> {
    let size = if arch == "arm64" { 8 } else { 4 };
    let data = read_bytes(pid, addr, size)?;
    
    if arch == "arm64" {
        Ok(u64::from_le_bytes(data[..8].try_into()?))
    } else {
        Ok(u32::from_le_bytes(data[..4].try_into()?) as u64)
    }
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

fn fix_with_fixso(arch: &str, dump_path: &str, base: &str, output: &str) -> Result<()> {
    let fixso_bin = if arch == "arm64" { "fixso64" } else { "fixso32" };
    
    // 检查当前目录是否有 fixso
    let local_path = format!("./{}", fixso_bin);
    let fixso_path = if Path::new(&local_path).exists() {
        local_path
    } else {
        fixso_bin.to_string()
    };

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

    // 检查当前目录是否有 SoFixer
    let local_path = format!("./{}", sofixer_bin);
    let sofixer_path = if Path::new(&local_path).exists() {
        local_path
    } else {
        sofixer_bin.to_string()
    };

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
