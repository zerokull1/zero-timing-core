// ZEROMANI (zerokull1) | 0x5A45524F4D414E49ULL
#![allow(dead_code)]

use core::arch::asm;

#[inline(always)]
pub fn read_quantum_cycles() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let lo: u32;
        let hi: u32;
        asm!("lfence", "rdtsc", "lfence", out("eax") lo, out("edx") hi, options(nomem, nostack));
        ((hi as u64) << 32) | (lo as u64)
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        let cnt: u64;
        asm!("isb", "mrs {}, cntvct_el0", "isb", out(reg) cnt, options(nomem, nostack));
        cnt
    }

    #[cfg(target_arch = "riscv64")]
    unsafe {
        let cyc: u64;
        asm!("fence rw, rw", "rdcycle {}", out(reg) cyc, options(nomem, nostack));
        cyc
    }

    #[cfg(target_arch = "s390x")]
    unsafe {
        let mut tod: u64 = 0;
        asm!("stckf 0({})", in(reg) &mut tod, options(nostack));
        tod
    }
}

#[inline(always)]
pub fn sync_quantum_edge() -> u64 {
    let start = read_quantum_cycles();
    loop {
        let now = read_quantum_cycles();
        if now != start {
            return now;
        }
    }
}

#[inline(always)]
pub fn quantum_pad_4() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("nop", "nop", "nop", "nop", "lfence", options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("nop", "nop", "nop", "nop", "isb", options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        asm!("nop", "nop", "nop", "nop", "fence rw, rw", options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "s390x")]
    unsafe {
        asm!("nop 0", "nop 0", "nop 0", "nop 0", options(nomem, nostack, preserves_flags));
    }
}

#[inline(always)]
const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = b;
        b = a % b;
        a = t;
    }
    if a == 0 { 1 } else { a }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct CrystalProfile {
    pub q_min: u64,
    pub q_step: u64,
    pub q_limit: u64,
}

impl CrystalProfile {
    pub fn calibrate() -> Self {
        let mut q_min = u64::MAX;
        let mut step_gcd = 0u64;

        for _ in 0..64 {
            let t0 = sync_quantum_edge();
            quantum_pad_4();
            core::hint::black_box(read_quantum_cycles().wrapping_sub(t0));
        }

        for _ in 0..256 {
            let t0 = sync_quantum_edge();
            quantum_pad_4();
            let d = read_quantum_cycles().wrapping_sub(t0);
            if d > 0 && d < q_min {
                q_min = d;
            }
            step_gcd = gcd_u64(step_gcd, d);
        }

        let q_step = if step_gcd == 0 || step_gcd > q_min { 1 } else { step_gcd };
        let q_limit = q_min.saturating_add(q_step.saturating_mul(4));

        Self { q_min, q_step, q_limit }
    }

    #[inline(always)]
    pub fn verify_window_branchless(&self, delta: u64) -> u64 {
        let overflow = self.q_limit.wrapping_sub(delta) >> 63;
        1 ^ overflow
    }
}

impl CrystalProfile {
    /// Квантильная самоподстройка под 100.00% L1d-коридор текущего CPU (без хардкода частот)
    pub fn calibrate_l1_100(base_line_ptr: *const u64) -> Self {
        let base = Self::calibrate();
        let mut q_min = u64::MAX;
        let mut q_max = 0u64;

        for _ in 0..256 {
            let t0 = sync_quantum_edge();
            let v = unsafe { core::ptr::read_volatile(base_line_ptr) };
            core::hint::black_box(v);
            let d = read_quantum_cycles().wrapping_sub(t0);
            if d > 0 && d <= base.q_min.saturating_mul(3) {
                if d < q_min { q_min = d; }
                if d > q_max { q_max = d; }
            }
        }
        if q_min == u64::MAX {
            return base;
        }
        Self {
            q_min,
            q_step: base.q_step,
            q_limit: q_max.saturating_add(base.q_step.saturating_mul(2)),
        }
    }
}
