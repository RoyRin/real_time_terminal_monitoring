use std::io::Write as _;

use aya::{
    maps::RingBuf,
    programs::TracePoint,
    Ebpf,
};
use chrono::Utc;
use serde::Serialize;
use tokio::io::unix::AsyncFd;
use uuid::Uuid;

/// Must match the struct layout in bpf-programs/src/main.rs.
#[repr(C)]
#[derive(Clone, Copy)]
struct ExecEvent {
    pid: u32,
    syscall: u32,
    comm: [u8; 16],
    filename: [u8; 256],
}

/// CommandEvent emitted as a JSON line to stdout.
#[derive(Serialize)]
struct CommandEvent {
    cmd: String,
    session_id: String,
    schema_version: u32,
    event_id: String,
    ts: String,
    pid: Option<u32>,
    resolved_path: Option<String>,
    exit_code: Option<i32>,
}

// The BPF object is compiled by build.rs (aya-build) and copied into OUT_DIR
// under the binary's name ("rtt-bpf-agent").
static BPF_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rtt-bpf-agent"));

fn read_proc_cmdline(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/cmdline", pid);
    let bytes = std::fs::read(&path).ok()?;
    let args: Vec<&str> = bytes.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| std::str::from_utf8(s).unwrap_or("?"))
        .collect();
    if args.is_empty() { None } else { Some(args.join(" ")) }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    // Session ID derived from agent PID for traceability.
    let session_id = format!("bpf-{}", std::process::id());

    let mut bpf = Ebpf::load(BPF_OBJECT)?;

    // Attach execve tracepoint
    {
        let program: &mut TracePoint = bpf
            .program_mut("sys_enter_execve")
            .expect("BPF program 'sys_enter_execve' not found")
            .try_into()?;
        program.load()?;
        program.attach("syscalls", "sys_enter_execve")?;
    }

    // Attach execveat tracepoint
    {
        let program: &mut TracePoint = bpf
            .program_mut("sys_enter_execveat")
            .expect("BPF program 'sys_enter_execveat' not found")
            .try_into()?;
        program.load()?;
        program.attach("syscalls", "sys_enter_execveat")?;
    }

    eprintln!("rtt-bpf-agent: attached to execve and execveat tracepoints");

    let ring_buf = RingBuf::try_from(bpf.map_mut("EXEC_EVENTS").unwrap())?;
    let mut async_fd = AsyncFd::new(ring_buf)?;

    let stdout = std::io::stdout();

    loop {
        let mut guard = async_fd.readable_mut().await?;
        let ring_buf = guard.get_inner_mut();

        while let Some(item) = ring_buf.next() {
            let bytes = item.as_ref();
            if bytes.len() < std::mem::size_of::<ExecEvent>() {
                continue;
            }

            let event: ExecEvent =
                unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const ExecEvent) };

            let filename = null_terminated_to_string(&event.filename);
            let comm = null_terminated_to_string(&event.comm);

            let cmd = read_proc_cmdline(event.pid)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if !filename.is_empty() { filename.clone() } else { comm.clone() }
                });

            let evt = CommandEvent {
                cmd,
                session_id: session_id.clone(),
                schema_version: 2,
                event_id: Uuid::new_v4().to_string(),
                ts: Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
                pid: Some(event.pid),
                resolved_path: if !filename.is_empty() {
                    Some(filename)
                } else {
                    None
                },
                exit_code: None,
            };

            let json = serde_json::to_string(&evt)?;
            let mut out = stdout.lock();
            writeln!(out, "{json}")?;
        }

        guard.clear_ready();
    }
}

fn null_terminated_to_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}
