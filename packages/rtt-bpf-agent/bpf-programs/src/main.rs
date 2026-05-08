#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_probe_read_user_str_bytes,
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
    EbpfContext,
};

/// Ring buffer holding exec events — 256 pages = 1 MiB.
#[map]
static EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 4096, 0);

/// Mirrors the struct written by BPF to the ring buffer.
/// Alignment ≤ 8 bytes is required by the ring-buffer helper.
#[repr(C)]
pub struct ExecEvent {
    pub pid: u32,
    /// 0 = execve, 1 = execveat
    pub syscall: u32,
    pub comm: [u8; 16],
    pub filename: [u8; 256],
}

/// Tracepoint: syscalls/sys_enter_execve
#[tracepoint]
pub fn sys_enter_execve(ctx: TracePointContext) -> u32 {
    handle_exec(&ctx, 0)
}

/// Tracepoint: syscalls/sys_enter_execveat
#[tracepoint]
pub fn sys_enter_execveat(ctx: TracePointContext) -> u32 {
    handle_exec(&ctx, 1)
}

/// Common handler. `syscall_id` is 0 for execve, 1 for execveat.
///
/// The raw tracepoint args layout (after the 8-byte syscall-id slot) is:
///   execve:    [filename_ptr: u64, argv_ptr: u64, envp_ptr: u64]
///   execveat:  [dirfd: u64,        filename_ptr: u64, ...]
///
/// So filename lives at:
///   execve    →  offset  8 (args[0])
///   execveat  →  offset 16 (args[1])
#[inline(always)]
fn handle_exec(ctx: &TracePointContext, syscall: u32) -> u32 {
    // pid of the process that is exec-ing
    let pid = ctx.pid();

    // current process name
    let comm = match ctx.command() {
        Ok(c) => c,
        Err(_) => return 0,
    };

    // pointer to the filename string in user space
    let filename_ptr_offset: usize = if syscall == 0 { 8 } else { 16 };
    let filename_ptr: u64 = unsafe {
        match ctx.read_at(filename_ptr_offset) {
            Ok(v) => v,
            Err(_) => return 0,
        }
    };

    // Read the filename string from user space
    let mut filename = [0u8; 256];
    if filename_ptr != 0 {
        let _ = unsafe {
            bpf_probe_read_user_str_bytes(filename_ptr as *const u8, &mut filename)
        };
    }

    // Reserve a slot in the ring buffer and write the event
    if let Some(mut entry) = EXEC_EVENTS.reserve::<ExecEvent>(0) {
        let event = entry.as_mut_ptr();
        unsafe {
            (*event).pid = pid;
            (*event).syscall = syscall;
            (*event).comm = comm;
            (*event).filename = filename;
        }
        entry.submit(0);
    }

    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
