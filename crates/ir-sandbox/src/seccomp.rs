//! Pure-Rust classic seccomp-BPF filter bytecode generator for Linux sandboxing (`IR-302`).

/// Supported target CPU architectures for seccomp `AUDIT_ARCH_*` validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompArch {
    X8664,
    Aarch64,
}

/// Returns the host [`SeccompArch`] when compiling on a supported Linux target.
pub fn host_seccomp_arch() -> Option<SeccompArch> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(SeccompArch::X8664)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(SeccompArch::Aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        None
    }
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const EPERM_U32: u32 = 1;

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// High-risk syscalls denied with `EPERM` on `x86_64` Linux.
const BLOCKED_SYSCALLS_X86_64: &[u32] = &[
    101, // ptrace
    155, // pivot_root
    161, // chroot
    165, // mount
    166, // umount2
    167, // swapon
    168, // swapoff
    169, // reboot
    175, // init_module
    176, // delete_module
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl
    272, // unshare
    298, // perf_event_open
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    313, // finit_module
    320, // kexec_file_load
    321, // bpf
    323, // userfaultfd
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    442, // mount_setattr
];

/// High-risk syscalls denied with `EPERM` on `aarch64` Linux.
const BLOCKED_SYSCALLS_AARCH64: &[u32] = &[
    39,  // umount2
    40,  // mount
    41,  // pivot_root
    51,  // chroot
    97,  // unshare
    104, // kexec_load
    105, // init_module
    106, // delete_module
    117, // ptrace
    142, // reboot
    217, // add_key
    218, // request_key
    219, // keyctl
    224, // swapon
    225, // swapoff
    241, // perf_event_open
    268, // setns
    270, // process_vm_readv
    271, // process_vm_writev
    273, // finit_module
    280, // bpf
    282, // userfaultfd
    294, // kexec_file_load
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    442, // mount_setattr
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

impl SockFilter {
    const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Self {
        Self { code, jt, jf, k }
    }

    fn write_le(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.code.to_le_bytes());
        out.push(self.jt);
        out.push(self.jf);
        out.extend_from_slice(&self.k.to_le_bytes());
    }
}

/// Generates a classic cBPF seccomp program compatible with `bwrap --seccomp <fd>`.
///
/// The filter enforces the expected `AUDIT_ARCH_*` (and rejects x32 ABI syscalls on `x86_64`),
/// returns `SECCOMP_RET_ERRNO | EPERM` for high-risk container-escape / keyring / kernel
/// syscalls, and allows normal execution syscalls.
pub fn generate_default_seccomp_bpf(arch: SeccompArch) -> Vec<u8> {
    let (audit_arch, blocked) = match arch {
        SeccompArch::X8664 => (AUDIT_ARCH_X86_64, BLOCKED_SYSCALLS_X86_64),
        SeccompArch::Aarch64 => (AUDIT_ARCH_AARCH64, BLOCKED_SYSCALLS_AARCH64),
    };

    let n = blocked.len();
    assert!(n <= 250, "blocked syscall table exceeds u8 BPF jump range");

    let mut insns = Vec::with_capacity(n + 8);
    // [0] Load seccomp_data.arch (offset 4)
    insns.push(SockFilter::new(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4));
    // [1] Verify expected arch; if equal, skip KILL and load nr.
    insns.push(SockFilter::new(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, audit_arch));
    // [2] Kill process on architecture mismatch.
    insns.push(SockFilter::new(
        BPF_RET | BPF_K,
        0,
        0,
        SECCOMP_RET_KILL_PROCESS,
    ));
    // [3] Load seccomp_data.nr (offset 0)
    insns.push(SockFilter::new(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0));

    if matches!(arch, SeccompArch::X8664) {
        // Reject x32 ABI syscalls (nr >= __X32_SYSCALL_BIT) before equality comparisons.
        insns.push(SockFilter::new(
            BPF_JMP | BPF_JGE | BPF_K,
            0,
            1,
            X32_SYSCALL_BIT,
        ));
        insns.push(SockFilter::new(
            BPF_RET | BPF_K,
            0,
            0,
            SECCOMP_RET_KILL_PROCESS,
        ));
    }

    // Jump to RET_ERRNO at the end if matched.
    for (idx, &nr) in blocked.iter().enumerate() {
        let jt = u8::try_from(n - idx).expect("jump distance fits u8");
        insns.push(SockFilter::new(BPF_JMP | BPF_JEQ | BPF_K, jt, 0, nr));
    }

    // Default allow.
    insns.push(SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW));
    // Deny with EPERM.
    insns.push(SockFilter::new(
        BPF_RET | BPF_K,
        0,
        0,
        SECCOMP_RET_ERRNO | EPERM_U32,
    ));

    let mut bytes = Vec::with_capacity(insns.len() * 8);
    for insn in insns {
        insn.write_le(&mut bytes);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_bpf(program: &[u8], arch: u32, nr: u32) -> u32 {
        assert_eq!(program.len() % 8, 0);
        let insns: Vec<SockFilter> = program
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| SockFilter {
                code: u16::from_le_bytes([c[0], c[1]]),
                jt: c[2],
                jf: c[3],
                k: u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
            })
            .collect();

        let mut pc = 0usize;
        let mut acc = 0u32;
        for _ in 0..insns.len() {
            let insn = insns[pc];
            match insn.code {
                x if x == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = match insn.k {
                        0 => nr,
                        4 => arch,
                        other => panic!("unexpected offset {other}"),
                    };
                    pc += 1;
                }
                x if x == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let jump = if acc == insn.k { insn.jt } else { insn.jf };
                    pc += 1 + jump as usize;
                }
                x if x == (BPF_JMP | BPF_JGE | BPF_K) => {
                    let jump = if acc >= insn.k { insn.jt } else { insn.jf };
                    pc += 1 + jump as usize;
                }
                x if x == (BPF_RET | BPF_K) => return insn.k,
                other => panic!("unexpected BPF opcode 0x{other:x}"),
            }
        }
        panic!("BPF program terminated without RET")
    }

    #[test]
    fn default_seccomp_bpf_enforces_arch_x32_and_blocks_high_risk_syscalls() {
        let x64 = generate_default_seccomp_bpf(SeccompArch::X8664);
        // Normal syscalls (read=0, write=1) allowed.
        assert_eq!(eval_bpf(&x64, AUDIT_ARCH_X86_64, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&x64, AUDIT_ARCH_X86_64, 1), SECCOMP_RET_ALLOW);
        // High-risk syscalls denied with EPERM.
        for nr in [101, 165, 250, 310, 321, 425, 428, 431, 442] {
            assert_eq!(
                eval_bpf(&x64, AUDIT_ARCH_X86_64, nr),
                SECCOMP_RET_ERRNO | EPERM_U32,
                "x86_64 syscall {nr} should be denied"
            );
        }
        // x32 ABI bypass kills process cleanly.
        assert_eq!(
            eval_bpf(&x64, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 101),
            SECCOMP_RET_KILL_PROCESS
        );
        // Wrong architecture kills process cleanly.
        assert_eq!(
            eval_bpf(&x64, AUDIT_ARCH_AARCH64, 0),
            SECCOMP_RET_KILL_PROCESS
        );

        let arm64 = generate_default_seccomp_bpf(SeccompArch::Aarch64);
        assert_eq!(eval_bpf(&arm64, AUDIT_ARCH_AARCH64, 63), SECCOMP_RET_ALLOW);
        for nr in [40, 117, 219, 270, 280, 425, 428, 431, 442] {
            assert_eq!(
                eval_bpf(&arm64, AUDIT_ARCH_AARCH64, nr),
                SECCOMP_RET_ERRNO | EPERM_U32,
                "aarch64 syscall {nr} should be denied"
            );
        }
        assert_eq!(
            eval_bpf(&arm64, AUDIT_ARCH_X86_64, 0),
            SECCOMP_RET_KILL_PROCESS
        );
    }
}
