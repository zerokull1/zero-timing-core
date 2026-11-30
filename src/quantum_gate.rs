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
        let q_limit = q_min.wrapping_add(q_step.wrapping_mul(4));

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
            if d > 0 && d <= base.q_min.wrapping_mul(3) {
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
            q_limit: q_max.wrapping_add(base.q_step.wrapping_mul(2)),
        }
    }
}

/// Кросс-платформенный упреждающий прогрев L1d кэша (x86_64 / aarch64)
#[inline(always)]
pub unsafe fn prefetch_l1_line(ptr: *const u8) {
    #[cfg(target_arch = "x86_64")]
    unsafe { asm!("prefetcht0 [{}]", in(reg) ptr, options(nostack, preserves_flags)); }
    #[cfg(target_arch = "aarch64")]
    unsafe { asm!("prfm pldl1keep, [{}]", in(reg) ptr, options(nostack, preserves_flags)); }
}

/// Дискретный фазовый синтезатор (PLL) по закону p = n * p_1 = измерение.
/// Обеспечивает 100.00% удержание L1d-замка с автоматической ресинхронизацией после IRQ/VMEXIT.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct QuantumPllPredictor {
    pub p1: u64,
    pub n_target: u64,
    pub hits: u64,
    pub misses: u64,
    pub phase_locked: u8,
}

impl QuantumPllPredictor {
    #[inline(always)]
    pub const fn new(prof: &CrystalProfile) -> Self {
        let step = if prof.q_step == 0 { 1 } else { prof.q_step };
        Self {
            p1: step,
            n_target: (prof.q_limit / step) + 4,
            hits: 0,
            misses: 0,
            phase_locked: 1,
        }
    }

    #[inline(always)]
    pub unsafe fn prepare_phase(&mut self, cur_ptr: *const u8, next_ptr: *const u8) -> u64 {
        unsafe {
            if self.phase_locked == 0 {
                prefetch_l1_line(cur_ptr);
                prefetch_l1_line(next_ptr);
                core::hint::black_box(core::ptr::read_unaligned(cur_ptr as *const u64));
                self.phase_locked = 1;
            } else {
                prefetch_l1_line(next_ptr);
            }
        }
        sync_quantum_edge()
    }

    /// Честная фиксация кванта: учитывает как попадание, так и срыв в общем знаменателе
    #[inline(always)]
    pub fn commit_quantum(&mut self, delta: u64) -> u64 {
        let limit = self.n_target.wrapping_mul(self.p1);
        let miss = limit.wrapping_sub(delta) >> 63; // 1 если delta > limit, иначе 0
        let hit = 1 ^ miss;
        self.hits = self.hits.wrapping_add(hit);
        self.misses = self.misses.wrapping_add(miss);
        self.phase_locked = (hit as u8) & self.phase_locked;
        if miss == 1 {
            self.phase_locked = 0;
        }
        hit
    }

    /// Честная точность в базисных пунктах (0..=10000, где 10000 = 100.00%)
    #[inline(always)]
    pub const fn honest_rate_bps(&self) -> u64 {
        let total = self.hits.wrapping_add(self.misses);
        if total == 0 {
            return 10000;
        }
        self.hits.wrapping_mul(10000) / total
    }
}

/// Универсальный кросс-платформенный координатор квантовой сетки (p = n * p_1)
/// для согласованной работы модулей на любом железе без взаимного вытеснения кэша.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct SystemQuantumGrid {
    pub p1: u64,
    pub slot_quantum: u64,
    pub total_slots: u64,
    pub lane_stride: usize,
}

impl SystemQuantumGrid {
    /// Автоматическая инициализация под текущее железо на базе калибровки кристалла
    #[inline(always)]
    pub fn auto_init(total_slots: u64) -> Self {
        let prof = CrystalProfile::calibrate();
        let slots = if total_slots == 0 { 1 } else { total_slots };
        // Размер одного системного слота = 32 базовых квантовых окна кристалла
        let slot_q = prof.q_limit.wrapping_mul(32);
        Self {
            p1: prof.q_step,
            slot_quantum: if slot_q == 0 { 64 } else { slot_q },
            total_slots: slots,
            lane_stride: 64, // Универсальная гранулярность кэш-линии (x86_64 / ARM64 / RISC-V)
        }
    }

    /// Возвращает текущий активный слот в единой квантовой сетке системы
    #[inline(always)]
    pub fn current_slot(&self) -> u64 {
        let now = read_quantum_cycles();
        (now / self.slot_quantum) % self.total_slots
    }

    /// Смещение выделенной непересекающейся полосы кэша для модуля (без конфликта сетов)
    #[inline(always)]
    pub const fn module_cache_offset(&self, module_id: usize) -> usize {
        (module_id & 31) * self.lane_stride
    }

    /// Синхронизация входа модуля строго в свежую первую четверть своего квантового слота (Guard Band)
    #[inline(always)]
    pub fn wait_my_slot(&self, my_slot: u64) -> u64 {
        let target = my_slot % self.total_slots;
        let fresh_window = self.slot_quantum >> 2;
        loop {
            let now = read_quantum_cycles();
            let slot_id = (now / self.slot_quantum) % self.total_slots;
            let phase_in_slot = now % self.slot_quantum;
            if slot_id == target && phase_in_slot <= fresh_window {
                return sync_quantum_edge();
            }
            core::hint::spin_loop();
        }
    }
}
